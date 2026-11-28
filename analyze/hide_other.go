//go:build !windows

package analyze

import "os/exec"

func hideWindow(cmd *exec.Cmd) {}
