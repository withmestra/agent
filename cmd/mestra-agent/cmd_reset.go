// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os/exec"
	"runtime"

	"withmestra.com/agent/agent"
	"withmestra.com/agent/platform/linux"
	"withmestra.com/agent/state"
)

// resetSystem is what reset does around the state directory on the machine. Every field may be nil.
type resetSystem struct {
	// stopAgent stops the agent service if it is running and reports whether it was.
	stopAgent func() (wasRunning bool, err error)
	// startAgent starts the agent service again.
	startAgent func() error
	// resetProfile stops the kiosk browser and empties its profile.
	resetProfile func(d *state.Dir) error
}

// linuxResetSystem is resetSystem for a machine installed from the package, used when reset works on the
// package's state directory.
func linuxResetSystem() resetSystem {
	return resetSystem{
		stopAgent: func() (bool, error) {
			if exec.Command("systemctl", "is-active", "--quiet", linux.AgentUnitName).Run() != nil {
				return false, nil
			}
			return true, execRunner("systemctl", "stop", linux.AgentUnitName)
		},
		startAgent: func() error { return execRunner("systemctl", "start", linux.AgentUnitName) },
		resetProfile: func(d *state.Dir) error {
			return linux.NewKiosk(linux.KioskConfig{State: d, PolicyFile: linux.DefaultPolicyFile}).ResetProfile(context.Background())
		},
	}
}

// resetSystemFor picks what reset does around the state directory: the package's services only for the package's
// state directory on Linux.
func resetSystemFor(dir string) resetSystem {
	if runtime.GOOS == "linux" && dir == defaultStateDir {
		return linuxResetSystem()
	}
	return resetSystem{}
}

// runReset is the reset command: it forgets the pairing, the stored config and the device key, so the device
// can pair again as a new device, and erases what the previous operator left: installed apps, cached media, the
// app's store and the kiosk browser's profile. The agent service is stopped while it works and started again.
func runReset(args []string, stdout, stderr io.Writer, sysFor func(dir string) resetSystem) int {
	fs := flag.NewFlagSet("reset", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state", defaultStateDir, "state directory")
	yes := fs.Bool("yes", false, "confirm: forget this device's identity and erase its apps and data")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: mestra-agent reset --yes [--state DIR]")
		return 2
	}
	if !*yes {
		fmt.Fprintln(stderr, "mestra-agent: reset forgets the pairing, the config and the device key, and erases the\n"+
			"installed apps, cached media, the app's stored data and the browser profile; the device will need\n"+
			"to be paired again as a new device. Run it again with --yes to go ahead.")
		return 2
	}
	sys := sysFor(*dir)
	d, err := state.Open(*dir)
	if err != nil {
		fmt.Fprintf(stderr, "mestra-agent: %v\n", err)
		return 1
	}
	wasRunning := false
	if sys.stopAgent != nil {
		if wasRunning, err = sys.stopAgent(); err != nil {
			fmt.Fprintf(stderr, "mestra-agent: stop the agent: %v\n", err)
			return 1
		}
	}
	status := 0
	if err := agent.Reset(d); err != nil {
		fmt.Fprintf(stderr, "mestra-agent: %v\n", err)
		status = 1
	}
	if sys.resetProfile != nil {
		if err := sys.resetProfile(d); err != nil {
			fmt.Fprintf(stderr, "mestra-agent: erase the browser profile: %v\n", err)
			status = 1
		}
	}
	if wasRunning && sys.startAgent != nil {
		if err := sys.startAgent(); err != nil {
			fmt.Fprintf(stderr, "mestra-agent: start the agent again: %v\n", err)
			status = 1
		}
	}
	if status != 0 {
		return status
	}
	if wasRunning {
		fmt.Fprintln(stdout, "Reset. The agent was started again and shows a new pairing code.")
	} else {
		fmt.Fprintln(stdout, "Reset. Pair this device again with: mestra-agent pair --server URL, or start the service.")
	}
	return 0
}
