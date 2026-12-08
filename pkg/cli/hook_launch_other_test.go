//go:build !windows

package cli

import "os/exec"

// antigravityLaunch is only called on Windows, where Antigravity runs hooks
// in cmd.exe.
func antigravityLaunch(command string) *exec.Cmd {
	panic("antigravityLaunch: Windows only")
}
