// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"image/png"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"withmestra.com/agent/agent"
	"withmestra.com/agent/fakeserver"
	"withmestra.com/agent/protocol"
	"withmestra.com/agent/state"
)

// lockedBuffer is a stdout the test can read while the agent writes to it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

var pairingCodeLine = regexp.MustCompile(`(?m)^Pairing code: (\S+)$`)

// codes returns the pairing codes printed so far, in order.
func (l *lockedBuffer) codes() []string {
	var out []string
	for _, m := range pairingCodeLine.FindAllStringSubmatch(l.String(), -1) {
		out = append(out, m[1])
	}
	return out
}

// The whole journey of the real agent loop against the fake server with no display: the code is printed and a
// claim succeeds, a URL app is running, a screenshot is uploaded as a PNG, the app restarts, and a removal makes
// the agent print a new code. The agent's heartbeat sleeps are the test's steps (the clock moves only with
// them), and every wait is bounded by a count of them.
func TestHeadlessRunAgainstFakeServer(t *testing.T) {
	t.Parallel()
	srv := fakeserver.New(fakeserver.Options{})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	out := &lockedBuffer{}
	env := headlessEnv(out)
	clock := newFakeClock()
	env.now = clock.now
	env.watchEvery = 1000 * time.Hour
	step := 0
	var deviceID, screenshotID, restartID string
	fail := func(format string, args ...any) error {
		t.Errorf(format, args...)
		cancel()
		return ctx.Err()
	}
	env.sleep = func(_ context.Context, d time.Duration) error {
		clock.advance(d)
		step++
		switch step {
		case 1: // waiting to be claimed: the code is on stdout
			codes := out.codes()
			if len(codes) != 1 {
				return fail("pairing codes on stdout = %v, want one", codes)
			}
			if _, err := srv.Claim(codes[0]); err != nil {
				return fail("claim: %v", err)
			}
		case 2: // the first heartbeat is in
			d, _ := state.Open(dir)
			p, ok, err := agent.LoadPairing(d)
			if err != nil || !ok {
				return fail("not paired after the claim: %v", err)
			}
			deviceID = p.DeviceID
			if srv.Status(deviceID) == nil {
				return fail("no heartbeat reached the server")
			}
			if _, err := srv.SetConfig(deviceID, protocol.App{Kind: protocol.AppURL, URL: "https://app.example.com/screen"}, protocol.Settings{}); err != nil {
				return fail("set config: %v", err)
			}
		case 3: // the config was taken and the app is "on screen"
			if !strings.Contains(out.String(), "Showing: https://app.example.com/screen#mestra-agent=") {
				return fail("the app was not shown:\n%s", out.String())
			}
		case 4: // the next heartbeat reports it
			st := srv.Status(deviceID)
			if st == nil || st.App.Kind != protocol.AppURL || !st.App.Running {
				return fail("status after the app = %+v, want a running url app", st)
			}
			var err error
			if screenshotID, err = srv.Queue(deviceID, protocol.Command{Action: protocol.ActionScreenshot}); err != nil {
				return fail("queue screenshot: %v", err)
			}
		case 5:
			img, err := png.Decode(bytes.NewReader(srv.Upload(screenshotID)))
			if err != nil {
				return fail("the screenshot upload is not a PNG: %v", err)
			}
			if b := img.Bounds(); b.Dx() != 64 || b.Dy() != 36 {
				return fail("screenshot is %v, want 64x36", b)
			}
			if restartID, err = srv.Queue(deviceID, protocol.Command{Action: protocol.ActionRestartApp}); err != nil {
				return fail("queue restart_app: %v", err)
			}
		case 6:
			rs := srv.Results(deviceID)
			if len(rs) != 2 || !rs[0].OK || !rs[1].OK {
				return fail("command results = %+v, want two ok (screenshot %s, restart %s)", rs, screenshotID, restartID)
			}
			if err := srv.Remove(deviceID); err != nil {
				return fail("remove: %v", err)
			}
		default:
			// The removal is found by the periodic refetch, up to ten heartbeats later.
			if codes := out.codes(); len(codes) >= 2 {
				if codes[1] == codes[0] {
					return fail("the second pairing code repeats the first: %v", codes)
				}
				cancel()
				return ctx.Err()
			}
			if step > 30 {
				return fail("the agent never noticed the removal")
			}
		}
		return nil
	}

	var errb bytes.Buffer
	if code := runRun(ctx, []string{"--server", ts.URL, "--state", dir}, out, &errb, env); code != 130 {
		t.Fatalf("exit %d, want 130; stderr:\n%s", code, errb.String())
	}
	if n := strings.Count(out.String(), "Showing: https://app.example.com/screen#"); n < 2 {
		t.Errorf("the app was shown %d times, want a restart to show it again:\n%s", n, out.String())
	}
}

// Only --headless skips the Linux gate: anything else on another system is refused with status 2.
func TestHeadlessFlagOnlyBypassesTheLinuxGate(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // a headless run that gets as far as waiting for the operator ends at once

	var out, errb bytes.Buffer
	if code := runCommand(ctx, []string{"--state", t.TempDir()}, &out, &errb, "darwin"); code != 2 {
		t.Fatalf("run without --headless on darwin: exit %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "only available on Linux") {
		t.Errorf("stderr %q does not say why", errb.String())
	}
	for _, args := range [][]string{{"--headless"}, {"-headless"}, {"--headless=true"}} {
		out.Reset()
		errb.Reset()
		code := runCommand(ctx, append(args, "--state", t.TempDir()), &out, &errb, "darwin")
		if code == 2 || strings.Contains(errb.String(), "only available on Linux") {
			t.Errorf("%v on darwin: exit %d, stderr %q; the gate was not skipped", args, code, errb.String())
		}
	}
	// An explicit false is not headless.
	errb.Reset()
	if code := runCommand(ctx, []string{"--headless=false", "--state", t.TempDir()}, &out, &errb, "darwin"); code != 2 {
		t.Errorf("--headless=false on darwin: exit %d, want 2", code)
	}
	// A value that is not a boolean is a usage error.
	if code := runCommand(ctx, []string{"--headless=maybe"}, &out, &errb, "linux"); code != 2 {
		t.Errorf("--headless=maybe: exit %d, want 2", code)
	}
}

func TestHeadlessScreenshotIsAValidPNG(t *testing.T) {
	t.Parallel()
	img, err := png.Decode(bytes.NewReader(headlessScreenshot()))
	if err != nil {
		t.Fatal(err)
	}
	if b := img.Bounds(); b.Dx() != 64 || b.Dy() != 36 {
		t.Fatalf("size %v", b)
	}
}

// A headless run must not use a real device's state: it needs a --state of its own.
func TestHeadlessNeedsItsOwnStateDirectory(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for name, args := range map[string][]string{
		"none":    {"--headless"},
		"default": {"--headless", "--state", defaultStateDir},
		"unclean": {"--headless", "--state", defaultStateDir + "/"},
	} {
		var out, errb bytes.Buffer
		if code := runCommand(ctx, args, &out, &errb, "linux"); code != 2 || !strings.Contains(errb.String(), "--state") {
			t.Errorf("%s: exit %d, stderr %q; want 2 naming --state", name, code, errb.String())
		}
	}
}

// Nothing after -- is a flag.
func TestHeadlessIsNotTakenAfterDoubleDash(t *testing.T) {
	t.Parallel()
	rest, headless, err := takeHeadless([]string{"--state", "x", "--", "--headless"})
	if err != nil || headless || strings.Join(rest, " ") != "--state x -- --headless" {
		t.Fatalf("rest %q headless %v err %v", rest, headless, err)
	}
	var out, errb bytes.Buffer
	if code := runCommand(context.Background(), []string{"--", "--headless"}, &out, &errb, "darwin"); code != 2 ||
		!strings.Contains(errb.String(), "only available on Linux") {
		t.Fatalf("exit %d, stderr %q; want the Linux gate", code, errb.String())
	}
}
