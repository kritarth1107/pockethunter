//go:build !windows

package main

import "os"

func isAdmin() bool            { return os.Geteuid() == 0 }
func systemRoot() string       { return "/" }
func ensureElevated(bool) bool { return true }
func enableVT() bool           { return true }
func setTitle(string)          {}
func consoleWidth() int        { return 110 }
