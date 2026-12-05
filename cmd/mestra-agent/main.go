// SPDX-License-Identifier: Apache-2.0

// Command mestra-agent is the open signage device agent.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"withmestra.com/agent/agent"
)

// version is set at build time with -X main.version=...
var version = "dev"

const usage = "usage: mestra-agent <command>\n\ncommands:\n  run       run the agent (--server URL until paired, --state DIR; --headless to test a server with no display, on any system)\n  pair      pair this device with a server (--server URL, --state DIR)\n  setup     set the server address and start the service (--server URL, --kiosk)\n  adopt-package  (used by the package) run the packaged version unless a newer one is installed\n  reset     forget the pairing and identity (--yes, --state DIR)\n  release   keygen and sign: make a release key and sign a build for self-update\n  version   print the version\n"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	agent.Version = version
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// run dispatches a subcommand and returns the process exit code.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version":
		fmt.Fprintf(stdout, "mestra-agent %s\n", version)
		return 0
	case "pair":
		return runPair(ctx, args[1:], stdout, stderr, agent.RealSleep)
	case "run":
		return runCommand(ctx, args[1:], stdout, stderr, runtime.GOOS)
	case "release":
		return runRelease(args[1:], stdout, stderr)
	case "adopt-package":
		return runAdoptPackage(args[1:], stdout, stderr)
	case "setup":
		return runSetup(args[1:], stdout, stderr, execRunner)
	case "reset":
		return runReset(args[1:], stdout, stderr, resetSystemFor)
	default:
		fmt.Fprintf(stderr, "mestra-agent: unknown command %q\n%s", args[0], usage)
		return 2
	}
}
