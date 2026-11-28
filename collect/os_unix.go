//go:build !windows

package collect

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func openShared(p string) (*os.File, error)  { return os.Open(p) }
func isLocked(err error) bool                { return false }
func createdTime(fi os.FileInfo) string      { return "" }
func isElevated() bool                       { return os.Geteuid() == 0 }
func FixedDrives(skipVolume string) []string { return nil }

func freeBytes(p string) int64 {
	var st syscall.Statfs_t
	if syscall.Statfs(p, &st) != nil {
		return 0
	}
	return int64(st.Bavail) * int64(st.Bsize)
}

func syncDrive(string) { syscall.Sync() }

// readOrigin returns the download source recorded by browsers on Linux
// (extended attributes user.xdg.origin.url / user.xdg.referrer.url).
func readOrigin(p string) (zone, host, ref string) {
	get := func(name string) string {
		buf := make([]byte, 2048)
		n, err := unix.Getxattr(p, name, buf)
		if err != nil || n <= 0 {
			return ""
		}
		return string(buf[:n])
	}
	return "", get("user.xdg.origin.url"), get("user.xdg.referrer.url")
}
