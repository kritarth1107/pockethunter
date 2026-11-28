//go:build linux || darwin

package device

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

// openPort opens a serial port in raw mode. The descriptor is non-blocking
// so read deadlines work.
func openPort(path string) (Port, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if t, err := unix.IoctlGetTermios(fd, ioctlGetTermios); err == nil {
		t.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON | unix.IXOFF
		t.Oflag &^= unix.OPOST
		t.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
		t.Cflag &^= unix.CSIZE | unix.PARENB
		t.Cflag |= unix.CS8 | unix.CREAD | unix.CLOCAL
		t.Cc[unix.VMIN], t.Cc[unix.VTIME] = 1, 0
		unix.IoctlSetTermios(fd, ioctlSetTermios, t)
	}
	return os.NewFile(uintptr(fd), path), nil
}

func candidates() []string {
	var out []string
	byID, _ := filepath.Glob("/dev/serial/by-id/*")
	for _, p := range byID {
		if strings.Contains(p, "PocketHunter") {
			out = append(out, p)
		}
	}
	for _, g := range []string{"/dev/ttyACM*", "/dev/cu.usbmodem*"} {
		m, _ := filepath.Glob(g)
		sort.Strings(m)
		out = append(out, m...)
	}
	return out
}

// EvidenceDrive returns the mount point of the device's evidence drive, or "".
func EvidenceDrive() string {
	if dev, err := filepath.EvalSymlinks("/dev/disk/by-label/" + EvidenceLabel); err == nil {
		if b, err := os.ReadFile("/proc/self/mounts"); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				f := strings.Fields(line)
				if len(f) >= 2 && f[0] == dev {
					return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\134`, `\`).Replace(f[1])
				}
			}
		}
	}
	for _, g := range []string{"/media/*/" + EvidenceLabel, "/run/media/*/" + EvidenceLabel, "/media/" + EvidenceLabel, "/Volumes/" + EvidenceLabel} {
		if m, _ := filepath.Glob(g); len(m) > 0 {
			return m[0]
		}
	}
	return ""
}
