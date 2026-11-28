//go:build windows

package main

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func isAdmin() bool { return windows.GetCurrentProcessToken().IsElevated() }

func systemRoot() string {
	d := os.Getenv("SystemDrive")
	if d == "" {
		d = "C:"
	}
	return d + `\`
}

// ensureElevated relaunches the program with the Windows administrator
// prompt (UAC). Returns false when the elevated copy has taken over.
func ensureElevated(batch bool) bool {
	if isAdmin() || batch {
		return true
	}
	exe, _ := os.Executable()
	cwd, _ := os.Getwd()
	args := strings.Join(os.Args[1:], " ")
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	params, _ := syscall.UTF16PtrFromString(args)
	dir, _ := syscall.UTF16PtrFromString(cwd)
	if err := windows.ShellExecute(0, verb, file, params, dir, windows.SW_NORMAL); err != nil {
		fmt.Println("Administrator permission was not given; continuing with limited access.")
		return true
	}
	return false
}

// enableVT turns on colour codes in the Windows 10/11 console.
func enableVT() bool {
	h := windows.Handle(os.Stdout.Fd())
	var mode uint32
	if windows.GetConsoleMode(h, &mode) != nil {
		return false
	}
	return windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) == nil
}

var procSetTitle = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetConsoleTitleW")

func setTitle(t string) {
	p, _ := syscall.UTF16PtrFromString(t)
	procSetTitle.Call(uintptr(unsafe.Pointer(p)))
}

func consoleWidth() int {
	var info windows.ConsoleScreenBufferInfo
	if windows.GetConsoleScreenBufferInfo(windows.Handle(os.Stdout.Fd()), &info) == nil {
		if w := int(info.Window.Right - info.Window.Left + 1); w > 40 {
			return w
		}
	}
	return 100
}
