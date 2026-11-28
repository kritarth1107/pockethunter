//go:build windows

package collect

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// openShared opens a file read-only while allowing other programs to keep
// reading, writing or deleting it, so files held open by a running browser
// or wallet can often still be copied. Backup semantics let an
// administrator read files the user account cannot.
func openShared(p string) (*os.File, error) {
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(u, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_SEQUENTIAL_SCAN, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	return os.NewFile(uintptr(h), p), nil
}

func isLocked(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}

func createdTime(fi os.FileInfo) string {
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		return time.Unix(0, d.CreationTime.Nanoseconds()).UTC().Format(time.RFC3339)
	}
	return ""
}

func isElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// FixedDrives returns roots of fixed (internal) drives except skipVolume.
func FixedDrives(skipVolume string) []string {
	var out []string
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil
	}
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		if len(skipVolume) >= 1 && strings.EqualFold(root[:1], skipVolume[:1]) {
			continue
		}
		p, _ := windows.UTF16PtrFromString(root)
		if windows.GetDriveType(p) == windows.DRIVE_FIXED {
			out = append(out, root)
		}
	}
	return out
}

func freeBytes(p string) int64 {
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return 0
	}
	var free, total, totalFree uint64
	if windows.GetDiskFreeSpaceEx(u, &free, &total, &totalFree) != nil {
		return 0
	}
	return int64(free)
}

// syncDrive flushes the pen drive's write cache (needs administrator).
func syncDrive(p string) {
	vol := filepath.VolumeName(p)
	if vol == "" {
		return
	}
	u, err := windows.UTF16PtrFromString(`\\.\` + vol)
	if err != nil {
		return
	}
	h, err := windows.CreateFile(u, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return
	}
	windows.FlushFileBuffers(h)
	windows.CloseHandle(h)
}

// readOrigin reads the Zone.Identifier stream Windows attaches to
// downloaded files (download page and file URL).
func readOrigin(p string) (zone, host, ref string) {
	f, err := os.Open(p + ":Zone.Identifier")
	if err != nil {
		return
	}
	defer f.Close()
	b := make([]byte, 4096)
	n, _ := f.Read(b)
	for _, line := range strings.Split(string(b[:n]), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "ZoneId="):
			zone = strings.TrimPrefix(line, "ZoneId=")
		case strings.HasPrefix(line, "HostUrl="):
			host = strings.TrimPrefix(line, "HostUrl=")
		case strings.HasPrefix(line, "ReferrerUrl="):
			ref = strings.TrimPrefix(line, "ReferrerUrl=")
		}
	}
	return
}
