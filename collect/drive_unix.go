//go:build !windows

package collect

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

// DriveSerial returns the filesystem UUID of the drive holding dir. For
// FAT/exFAT pen drives this is the volume serial (e.g. "1A2B-3C4D"), the
// same value Windows reports.
func DriveSerial(dir string) string {
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return ""
	}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return ""
	}
	defer f.Close()
	best, dev := "", ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		sep := -1
		for i, x := range fields {
			if x == "-" {
				sep = i
				break
			}
		}
		if len(fields) < 5 || sep < 0 || sep+2 >= len(fields) {
			continue
		}
		mp := strings.ReplaceAll(fields[4], `\040`, " ")
		if (dir == mp || strings.HasPrefix(dir, strings.TrimSuffix(mp, "/")+"/")) && len(mp) > len(best) {
			best, dev = mp, fields[sep+2]
		}
	}
	if !strings.HasPrefix(dev, "/dev/") {
		return ""
	}
	target, err := filepath.EvalSymlinks(dev)
	if err != nil {
		return ""
	}
	ents, _ := os.ReadDir("/dev/disk/by-uuid")
	for _, e := range ents {
		if t, err := filepath.EvalSymlinks(filepath.Join("/dev/disk/by-uuid", e.Name())); err == nil && t == target {
			return strings.ToUpper(e.Name())
		}
	}
	return ""
}
