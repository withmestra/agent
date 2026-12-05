// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"withmestra.com/agent/agent"
	"withmestra.com/agent/state"
)

const defaultStateDir = "/var/lib/mestra-agent"

// runPair is the pair command: it prints a pairing code and waits until an operator claims it.
func runPair(ctx context.Context, args []string, stdout, stderr io.Writer, sleep agent.Sleeper) int {
	fs := flag.NewFlagSet("pair", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", "", "server URL (https)")
	dir := fs.String("state", defaultStateDir, "state directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *server == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: mestra-agent pair --server https://… [--state DIR]")
		return 2
	}
	d, err := state.Open(*dir)
	if err != nil {
		fmt.Fprintf(stderr, "mestra-agent: %v\n", err)
		return 1
	}
	show := func(code string) {
		fmt.Fprintf(stdout, "Pairing code: %s\nEnter it on the server to claim this device.\n", code)
	}
	err = agent.PairNew(ctx, *server, show, d, sleep, time.Now)
	switch {
	case err == nil:
		fmt.Fprintln(stdout, "Paired.")
		return 0
	case errors.Is(err, context.Canceled):
		return 130
	default:
		fmt.Fprintf(stderr, "mestra-agent: %v\n", err)
		return 1
	}
}
