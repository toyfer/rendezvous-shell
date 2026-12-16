// Command rdvsh is the single distribution binary of rendezvous-shell.
//
// Subcommands:
//
//	rdvsh agent  run a terminal agent (registers with a relay, executes execs)
//	rdvsh relay  run the rendezvous: registry + agent connections + MCP front + OAuth
//	rdvsh front  run only the MCP front + OAuth, proxying to a relay
//
// Mode A (self-hosted relay) is the mode implemented in this release;
// modes B/C of the design are future work. See README.md and docs/.
package main

import (
	"fmt"
	"os"

	"rendezvous-shell/internal/agentrun"
	"rendezvous-shell/internal/relayrun"
)

// Version is the release version of this build.
const Version = "0.1.0"

func usage() {
	fmt.Fprintf(os.Stderr, `rendezvous-shell (rdvsh) %s — one binary per terminal, one MCP endpoint for all of them.

Usage:
  rdvsh agent  [flags]   run a terminal agent
  rdvsh relay  [flags]   run the rendezvous (registry + MCP front + OAuth)
  rdvsh front  [flags]   run only the MCP front + OAuth, proxying to a relay
  rdvsh version          print the version

Run "rdvsh <subcommand> -h" for that subcommand's flags.
`, Version)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "agent":
		agentrun.Run(os.Args[2:])
	case "relay":
		relayrun.Run(os.Args[2:])
	case "front":
		relayrun.RunFront(os.Args[2:])
	case "version", "-version", "--version":
		fmt.Println("rdvsh", Version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}
