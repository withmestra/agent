// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"withmestra.com/agent/agent"
	"withmestra.com/agent/device"
	"withmestra.com/agent/fakeserver"
	"withmestra.com/agent/localapi"
	"withmestra.com/agent/panelctl"
	"withmestra.com/agent/protocol"
	"withmestra.com/agent/state"
)

type recordingKiosk struct {
	mu     sync.Mutex
	shown  []string
	resets int
}

func (k *recordingKiosk) Show(_ context.Context, u string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.shown = append(k.shown, u)
	return nil
}
func (k *recordingKiosk) Restart(context.Context) error       { return nil }
func (k *recordingKiosk) Alive(context.Context) (bool, error) { return true, nil }
func (k *recordingKiosk) Stop(context.Context) error          { return nil }
func (k *recordingKiosk) ResetProfile(context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.resets++
	return nil
}

func (k *recordingKiosk) last() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.shown) == 0 {
		return ""
	}
	return k.shown[len(k.shown)-1]
}

// code returns the pairing code on the status page the kiosk was last pointed at, or "".
func (k *recordingKiosk) code() string {
	u, err := url.Parse(k.last())
	if err != nil || u.Path != "/offline" {
		return ""
	}
	q, _ := url.ParseQuery(u.EscapedFragment())
	return q.Get("code")
}

// fakeClock is the device's clock: it moves only when a test's sleep moves it, so every wait ends the next
// heartbeat without any real time passing. It starts at the real time because the fake server checks request
// timestamps against its own clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Now()} }

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func testEnv(clock *fakeClock, sleep agent.Sleeper) (runEnv, *recordingKiosk) {
	k := &recordingKiosk{}
	return runEnv{
		sleep: sleep,
		now:   clock.now,
		// These tests count sleeps by heartbeat, so the watchdog's checks are due far apart.
		watchEvery: 1000 * time.Hour,
		newOps: func(*state.Dir, *panelctl.Control, func() string) device.Ops {
			return device.NewFake()
		},
		newKiosk: func(*state.Dir, *localapi.Server) agent.Kiosk { return k },
	}, k
}

// The whole journey on one machine, with the server, the browser and the machine faked: pair with a code shown
// on screen, take the config, show the app, and pair again after the server removes the device.
func TestRunPairsShowsTheAppAndPairsAgainAfterRemoval(t *testing.T) {
	t.Parallel()
	srv := fakeserver.New(fakeserver.Options{})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var kiosk *recordingKiosk
	var env runEnv
	clock := newFakeClock()
	step := 0
	var firstCode, deviceID string
	sleep := func(sctx context.Context, d time.Duration) error {
		clock.advance(d)
		step++
		switch step {
		case 1: // pairing is waiting for the operator: the code must be on screen
			firstCode = kiosk.code()
			if firstCode == "" {
				t.Errorf("no code on screen; the kiosk shows %q", kiosk.last())
				cancel()
				return ctx.Err()
			}
			if _, err := srv.Claim(firstCode); err != nil {
				t.Error(err)
			}
		case 2: // the agent has sent its first heartbeat
			d, _ := state.Open(dir)
			p, ok, err := agent.LoadPairing(d)
			if err != nil || !ok {
				t.Errorf("not paired after the claim: %v", err)
				cancel()
				return ctx.Err()
			}
			deviceID = p.DeviceID
			if srv.Status(deviceID) == nil {
				t.Error("no heartbeat reached the server")
			}
			if _, err := srv.SetConfig(deviceID, protocol.App{Kind: protocol.AppURL, URL: "https://app.example.com/screen"}, protocol.Settings{}); err != nil {
				t.Error(err)
			}
		case 3: // the config was applied: the app is on screen
			if got := kiosk.last(); !strings.HasPrefix(got, "https://app.example.com/screen#mestra-agent=") {
				t.Errorf("the kiosk shows %q, want the app", got)
			}
			if err := srv.Remove(deviceID); err != nil {
				t.Error(err)
			}
		default:
			// The server's removal is found by the periodic refetch, up to ten heartbeats later: wait for the
			// agent to pair again, with a bound on the heartbeats.
			c := kiosk.code()
			if c == "" || c == firstCode {
				if step > 20 {
					t.Error("the agent never noticed the removal")
					cancel()
					return ctx.Err()
				}
				return nil
			}
			d, _ := state.Open(dir)
			if _, ok, _ := agent.LoadPairing(d); ok {
				t.Error("the pairing survived the removal")
			}
			cancel()
			return ctx.Err()
		}
		return nil
	}
	env, kiosk = testEnv(clock, sleep)

	var out, errb bytes.Buffer
	code := runRun(ctx, []string{"--server", ts.URL, "--state", dir}, &out, &errb, env)
	if code != 130 {
		t.Fatalf("exit %d, want 130; stderr:\n%s", code, errb.String())
	}
	if !strings.Contains(out.String(), "Pairing code: "+firstCode) {
		t.Errorf("stdout %q has no pairing code", out.String())
	}
	if kiosk.shown[0] == "" || !strings.Contains(kiosk.shown[0], "/offline#message=Waiting+for+network") {
		t.Errorf("first thing on screen: %q", kiosk.shown[0])
	}
}

func TestRunWithoutAServerAddressWhenNotPaired(t *testing.T) {
	t.Setenv(serverEnv, "")
	// The agent waits with the explanation on screen instead of exiting (and being restarted every few seconds);
	// the test's sleep ends the wait as stopping the service would.
	waits := 0
	env, kiosk := testEnv(newFakeClock(), func(context.Context, time.Duration) error { waits++; return context.Canceled })
	var out, errb bytes.Buffer
	if code := runRun(context.Background(), []string{"--state", t.TempDir()}, &out, &errb, env); code != 130 || waits != 1 {
		t.Fatalf("exit %d after %d waits, want 130 after waiting", code, waits)
	}
	if !strings.Contains(errb.String(), "--server") {
		t.Errorf("stderr %q does not say how to fix it", errb.String())
	}
	if !strings.Contains(kiosk.last(), "/offline#") {
		t.Errorf("nothing explains it on screen: %q", kiosk.last())
	}
}

func TestRunTakesTheServerFromTheEnvironment(t *testing.T) {
	srv := fakeserver.New(fakeserver.Options{})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	t.Setenv(serverEnv, ts.URL)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var kiosk *recordingKiosk
	var env runEnv
	env, kiosk = testEnv(newFakeClock(), func(context.Context, time.Duration) error {
		if kiosk.code() == "" {
			t.Error("no pairing code on screen")
		}
		cancel()
		return ctx.Err()
	})
	var out, errb bytes.Buffer
	if code := runRun(ctx, []string{"--state", t.TempDir()}, &out, &errb, env); code != 130 {
		t.Fatalf("exit %d; stderr %s", code, errb.String())
	}
}

func TestRunArguments(t *testing.T) {
	t.Parallel()
	env, _ := testEnv(newFakeClock(), func(context.Context, time.Duration) error { return nil })
	for name, args := range map[string][]string{
		"bad flag":  {"--nope"},
		"extra arg": {"--state", "x", "extra"},
	} {
		var out, errb bytes.Buffer
		if code := runRun(context.Background(), args, &out, &errb, env); code != 2 {
			t.Errorf("%s: exit %d, want 2", name, code)
		}
	}
}

// A paired device whose key is gone does not make a new one (the server would not know it): it says so and
// waits for the operator to reset it.
func TestRunPairedWithoutAKeyRefuses(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	d, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.WriteJSON(agent.PairingFile, agent.Pairing{ServerURL: "https://server.example", DeviceID: "dev-1",
		ServerKeys: []string{"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}); err != nil {
		t.Fatal(err)
	}
	env, kiosk := testEnv(newFakeClock(), func(context.Context, time.Duration) error { return context.Canceled })
	var out, errb bytes.Buffer
	if code := runRun(context.Background(), []string{"--state", dir}, &out, &errb, env); code != 130 {
		t.Fatalf("exit %d; stderr %s", code, errb.String())
	}
	if !strings.Contains(errb.String(), "device.key") || !strings.Contains(errb.String(), "reset") {
		t.Errorf("stderr %q does not explain it", errb.String())
	}
	if _, err := os.Stat(d.Path("device.key")); !os.IsNotExist(err) {
		t.Fatalf("a new key was made: %v", err)
	}
	if !strings.Contains(kiosk.last(), "/offline#") || !strings.Contains(kiosk.last(), "key") {
		t.Errorf("the screen shows %q", kiosk.last())
	}
}
