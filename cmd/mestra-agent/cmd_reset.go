// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"io"

	"withmestra.com/agent/agent"
	"withmestra.com/agent/state"
)

// runReset is the reset command: it forgets the pairing, the stored config and the device key, so the device
// can pair again as a new device.
func runReset(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reset", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state", defaultStateDir, "state directory")
	yes := fs.Bool("yes", false, "confirm: forget this device's identity")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: mestra-agent reset --yes [--state DIR]")
		return 2
	}
	if !*yes {
		fmt.Fprintln(stderr, "mestra-agent: reset forgets the pairing, the config and the device key; the device\n"+
			"will need to be paired again as a new device. Run it again with --yes to go ahead.")
		return 2
	}
	d, err := state.Open(*dir)
	if err == nil {
		if err = agent.Reset(d); err == nil {
			err = agent.ForgetPending(d)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "mestra-agent: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "Reset. Pair this device again with: mestra-agent pair --server URL")
	return 0
}
