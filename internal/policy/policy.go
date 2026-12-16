// Package policy implements the v1 read-only mode check.
//
// HONEST LIMITATION (also stated in the README): this is a string-based
// denylist heuristic. It is trivially bypassable (e.g. via shell indirection,
// interpreters, or commands not on the list) and is NOT a true read-only
// guarantee. It exists as a speed bump against accidental or casually
// prompted destructive commands (DESIGN §8.5, threat T4), not as a security
// boundary. For a real boundary, run the agent inside a VM/container or as
// an unprivileged user.
package policy

import "strings"

// Deny patterns: substrings that mark a command as write-capable.
var denySubstrings = []string{
	">", ">>", " tee ", "|tee ", " rm ", "rm -", " mv ", " cp ", " dd ",
	" mkfs", " chmod", " chown", " mkdir", " rmdir", " touch ", " ln ",
	" kill", " pkill", " shutdown", " reboot", " systemctl start",
	" systemctl stop", " systemctl restart", " service ", " apt ",
	" apt-get", " dnf ", " yum ", " pacman", " brew install",
	" pip install", " npm install", " curl -X POST", " curl -X PUT",
	" curl -X DELETE", " wget ", " sed -i", " awk -i", " perl -i",
	" python", " python3", " node ", " ruby", " bash -c", " sh -c",
	" eval ", " exec ", " sudo ", " su ", " mount", " umount",
	" git push", " git commit", " git reset", " docker ", " kubectl ",
	" truncate", " shred", " wipe", " fdisk", " parted",
}

// Deny prefixes: command starts (after trimming) that are write-capable.
var denyPrefixes = []string{
	"rm ", "rm\t", "mv ", "cp ", "dd ", "mkdir", "rmdir", "touch ",
	"chmod", "chown", "kill", "sudo", "su ", "eval", "exec ",
}

// CheckReadOnly returns (allowed, reason). allowed=false means the command
// was judged write-capable by the heuristic.
func CheckReadOnly(command string) (bool, string) {
	c := " " + strings.ToLower(strings.TrimSpace(command)) + " "
	for _, p := range denySubstrings {
		if strings.Contains(c, p) {
			return false, "matched deny pattern " + strings.TrimSpace(p)
		}
	}
	trimmed := strings.TrimSpace(strings.ToLower(command))
	for _, p := range denyPrefixes {
		if strings.HasPrefix(trimmed, p) {
			return false, "matched deny prefix " + strings.TrimSpace(p)
		}
	}
	// Command substitution / backticks can hide anything.
	if strings.Contains(command, "$(") || strings.Contains(command, "`") {
		return false, "command substitution is not allowed in read-only mode"
	}
	return true, ""
}
