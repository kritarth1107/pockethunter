package device

import (
	"os"
	"sort"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type winPort struct {
	h        windows.Handle
	deadline time.Time
}

// openPort opens a COM port (the inbox usbser.sys driver serves the device).
func openPort(path string) (Port, error) {
	name := path
	if !strings.HasPrefix(name, `\\.\`) {
		name = `\\.\` + name
	}
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil, err
	}
	var dcb windows.DCB
	dcb.DCBlength = uint32(unsafe.Sizeof(dcb))
	if windows.GetCommState(h, &dcb) == nil {
		dcb.BaudRate, dcb.ByteSize, dcb.Parity, dcb.StopBits = 115200, 8, 0, 0
		dcb.Flags = 0x01 | 0x10 // fBinary, DTR on (the device shows "connected")
		windows.SetCommState(h, &dcb)
	}
	windows.SetCommTimeouts(h, &windows.CommTimeouts{ReadIntervalTimeout: 0xFFFFFFFF, ReadTotalTimeoutMultiplier: 0xFFFFFFFF,
		ReadTotalTimeoutConstant: 100, WriteTotalTimeoutConstant: 2000})
	return &winPort{h: h}, nil
}

func (w *winPort) Read(b []byte) (int, error) {
	for {
		var n uint32
		if err := windows.ReadFile(w.h, b, &n, nil); err != nil {
			return int(n), err
		}
		if n > 0 {
			return int(n), nil
		}
		if !w.deadline.IsZero() && time.Now().After(w.deadline) {
			return 0, os.ErrDeadlineExceeded
		}
	}
}

func (w *winPort) Write(b []byte) (int, error) {
	var n uint32
	err := windows.WriteFile(w.h, b, &n, nil)
	return int(n), err
}

func (w *winPort) Close() error                      { return windows.CloseHandle(w.h) }
func (w *winPort) SetReadDeadline(t time.Time) error { w.deadline = t; return nil }

// candidates lists USB CDC serial ports (\Device\USBSER…) only, so other
// serial devices are never probed.
func candidates() []string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DEVICEMAP\SERIALCOMM`, registry.READ)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadValueNames(-1)
	var out []string
	for _, n := range names {
		if !strings.Contains(strings.ToUpper(n), "USBSER") {
			continue
		}
		if v, _, err := k.GetStringValue(n); err == nil {
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

// EvidenceDrive returns the root (e.g. `E:\`) of the drive labelled PH-EVIDENCE, or "".
func EvidenceDrive() string {
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return ""
	}
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		p, _ := windows.UTF16PtrFromString(root)
		label := make([]uint16, 64)
		if windows.GetVolumeInformation(p, &label[0], uint32(len(label)), nil, nil, nil, nil, 0) == nil &&
			strings.EqualFold(windows.UTF16ToString(label), EvidenceLabel) {
			return root
		}
	}
	return ""
}
