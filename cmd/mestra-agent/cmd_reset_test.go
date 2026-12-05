// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"withmestra.com/agent/agent"
	"withmestra.com/agent/state"
)

func TestResetNeedsYes(t *testing.T) {
	t.Parallel()
	var out, errb bytes.Buffer
	if code := runReset([]string{"--state", t.TempDir()}, &out, &errb, func(string) resetSystem { return resetSystem{} }); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "--yes") {
		t.Errorf("stderr %q", errb.String())
	}
}

// Reset stops the agent, erases the identity and the previous operator's data and browser profile, and starts the
// agent again.
func TestResetWipesAndRestartsTheAgent(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	d, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	d.WriteJSON(agent.PairingFile, agent.Pairing{DeviceID: "dev-1"})
	d.WriteFile("device.key", []byte("k\n"))
	d.WriteFile("store/k.value", []byte("v"))
	d.WriteFile("cache/index.json", []byte("{}"))
	os.MkdirAll(d.Path("apps", "abc"), 0o700)

	var steps []string
	sys := resetSystem{
		stopAgent: func() (bool, error) { steps = append(steps, "stop"); return true, nil },
		startAgent: func() error {
			steps = append(steps, "start")
			if _, err := os.Stat(d.Path(agent.PairingFile)); !os.IsNotExist(err) {
				t.Error("the agent was started before the pairing was erased")
			}
			return nil
		},
		resetProfile: func(*state.Dir) error { steps = append(steps, "profile"); return nil },
	}
	var out, errb bytes.Buffer
	if code := runReset([]string{"--yes", "--state", dir}, &out, &errb, func(got string) resetSystem {
		if got != dir {
			t.Errorf("system for %q", got)
		}
		return sys
	}); code != 0 {
		t.Fatalf("exit %d; stderr %s", code, errb.String())
	}
	if strings.Join(steps, ",") != "stop,profile,start" {
		t.Fatalf("steps %v", steps)
	}
	for _, name := range []string{agent.PairingFile, "device.key"} {
		if _, err := os.Stat(d.Path(name)); !os.IsNotExist(err) {
			t.Errorf("%s survived: %v", name, err)
		}
	}
	for _, sub := range []string{"apps", "cache", "store"} {
		if es, _ := os.ReadDir(d.Path(sub)); len(es) != 0 {
			t.Errorf("%s/ holds %v", sub, es)
		}
	}
}

func TestResetLeavesAStoppedAgentStopped(t *testing.T) {
	t.Parallel()
	started := false
	sys := resetSystem{
		stopAgent:  func() (bool, error) { return false, nil },
		startAgent: func() error { started = true; return nil },
	}
	var out, errb bytes.Buffer
	if code := runReset([]string{"--yes", "--state", t.TempDir()}, &out, &errb, func(string) resetSystem { return sys }); code != 0 {
		t.Fatalf("exit %d; stderr %s", code, errb.String())
	}
	if started {
		t.Fatal("started an agent that was not running")
	}
}

func noResetSystem(string) resetSystem { return resetSystem{} }
