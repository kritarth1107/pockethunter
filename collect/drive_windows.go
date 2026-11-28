//go:build windows

package collect

import (
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// DriveSerial returns the volume serial (e.g. "1A2B-3C4D") of the drive
// holding dir. FAT/exFAT pen drives show the same serial on Linux.
func DriveSerial(dir string) string {
	vol := filepath.VolumeName(dir)
	if vol == "" {
		return ""
	}
	root, err := windows.UTF16PtrFromString(vol + `\`)
	if err != nil {
		return ""
	}
	var serial, maxLen, flags uint32
	if err := windows.GetVolumeInformation(root, nil, 0, &serial, &maxLen, &flags, nil, 0); err != nil {
		return ""
	}
	return fmt.Sprintf("%04X-%04X", serial>>16, serial&0xFFFF)
}
