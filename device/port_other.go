//go:build !linux && !darwin && !windows

package device

import "errors"

func openPort(path string) (Port, error) {
	return nil, errors.New("serial ports are not supported on this system")
}
func candidates() []string { return nil }

// EvidenceDrive is not supported on this system.
func EvidenceDrive() string { return "" }
