// SPDX-License-Identifier: Apache-2.0

// Command mestra-agent is the open signage device agent.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
)

// version is set at build time with -X main.version=...
var version = "dev"

const usage = "usage: mestra-agent <command>\n\ncommands:\n  version   print the version\n"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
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
	default:
		fmt.Fprintf(stderr, "mestra-agent: unknown command %q\n%s", args[0], usage)
		return 2
	}
}
