//go:build !windows

package agentrun

import (
	"os"
	"os/exec"
	"syscall"
)

// configureProcessGroup makes timeout cancellation kill the whole process
// group, not just the shell.
func configureProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
}

// shellInvocation returns the local shell invocation for one command string.
func shellInvocation(command string) (string, []string) {
	shell := os.Getenv("SHELL")
	if shell == "" {
		shell = "/bin/sh"
	}
	return shell, []string{"-c", command}
}
