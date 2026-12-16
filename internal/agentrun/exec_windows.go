//go:build windows

package agentrun

import (
	"os"
	"os/exec"
)

// configureProcessGroup on Windows: there is no process-group kill in the
// standard library; cancelling kills the shell process itself. (Commands
// that spawn detached children may outlive a timeout on Windows — a known
// v0.1.0 limitation.)
func configureProcessGroup(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
}

// shellInvocation uses $SHELL when set (e.g. Git Bash / MSYS2), otherwise
// the native command interpreter.
func shellInvocation(command string) (string, []string) {
	if shell := os.Getenv("SHELL"); shell != "" {
		return shell, []string{"-c", command}
	}
	comspec := os.Getenv("ComSpec")
	if comspec == "" {
		comspec = "cmd.exe"
	}
	return comspec, []string{"/C", command}
}
