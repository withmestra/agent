// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"withmestra.com/agent/agent"
	"withmestra.com/agent/fakeserver"
	"withmestra.com/agent/state"
)

var codeLine = regexp.MustCompile(`Pairing code: (\d{6})`)

func TestPairCommandClaimed(t *testing.T) {
	t.Parallel()
	srv := fakeserver.New(fakeserver.Options{})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	dir := t.TempDir()
	var out, errb bytes.Buffer
	sleep := func(ctx context.Context, d time.Duration) error {
		m := codeLine.FindStringSubmatch(out.String())
		if m == nil {
			t.Error("the code was not printed before the first wait")
			return context.Canceled
		}
		_, err := srv.Claim(m[1])
		return err
	}
	code := runPair(context.Background(), []string{"--server", ts.URL, "--state", dir}, &out, &errb, sleep)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
	d, _ := state.Open(dir)
	if p, ok, err := agent.LoadPairing(d); err != nil || !ok || p.ServerURL != ts.URL {
		t.Fatalf("pairing = %+v, %v, %v", p, ok, err)
	}
	// A second run refuses and leaves the pairing alone.
	out.Reset()
	if code := runPair(context.Background(), []string{"--server", ts.URL, "--state", dir}, &out, &errb, sleep); code != 1 {
		t.Fatalf("second run exit %d, want 1", code)
	}
}

func TestPairCommandInterrupted(t *testing.T) {
	t.Parallel()
	ts := httptest.NewServer(fakeserver.New(fakeserver.Options{}))
	defer ts.Close()
	ctx, cancel := context.WithCancel(context.Background())
	var out, errb bytes.Buffer
	sleep := func(ctx context.Context, d time.Duration) error {
		cancel() // Ctrl-C while waiting
		return ctx.Err()
	}
	code := runPair(ctx, []string{"--server", ts.URL, "--state", t.TempDir()}, &out, &errb, sleep)
	if code != 130 {
		t.Fatalf("exit %d, want 130 (stderr %q)", code, errb.String())
	}
	if !codeLine.MatchString(out.String()) {
		t.Fatalf("stdout %q has no code", out.String())
	}
}

func TestPairCommandArguments(t *testing.T) {
	t.Parallel()
	sleep := func(context.Context, time.Duration) error { return nil }
	for name, tc := range map[string]struct {
		args []string
		want int
	}{
		"no server":   {[]string{"--state", "x"}, 2},
		"bad flag":    {[]string{"--nope"}, 2},
		"extra arg":   {[]string{"--server", "https://a.example.com", "x"}, 2},
		"http remote": {[]string{"--server", "http://a.example.com", "--state", t.TempDir()}, 1},
	} {
		var out, errb bytes.Buffer
		if got := runPair(context.Background(), tc.args, &out, &errb, sleep); got != tc.want {
			t.Errorf("%s: exit %d, want %d", name, got, tc.want)
		}
	}
	var out, errb bytes.Buffer
	runPair(context.Background(), []string{"--server", "http://a.example.com", "--state", t.TempDir()}, &out, &errb, sleep)
	if !strings.Contains(errb.String(), "https") {
		t.Errorf("stderr %q does not explain", errb.String())
	}
}

func TestResetCommand(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	d, _ := state.Open(dir)
	for _, f := range []string{agent.PairingFile, agent.ConfigFile, "device.key", agent.PendingFile, "keep.txt"} {
		if err := d.WriteFile(f, []byte("{}")); err != nil {
			t.Fatal(err)
		}
	}
	var out, errb bytes.Buffer
	if code := runReset([]string{"--state", dir}, &out, &errb, noResetSystem); code != 2 {
		t.Fatalf("without --yes: exit %d, want 2", code)
	}
	if _, err := os.Stat(d.Path(agent.PairingFile)); err != nil {
		t.Fatal("erased without confirmation")
	}
	if code := runReset([]string{"--yes", "--state", dir}, &out, &errb, noResetSystem); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
	for _, f := range []string{agent.PairingFile, agent.ConfigFile, "device.key", agent.PendingFile} {
		if _, err := os.Stat(d.Path(f)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s survived reset", f)
		}
	}
	if _, err := os.Stat(d.Path("keep.txt")); err != nil {
		t.Error("an unrelated file was removed")
	}
	// Dispatch and a second run on an empty directory both work.
	if code := run(context.Background(), []string{"reset", "--yes", "--state", dir}, &out, &errb); code != 0 {
		t.Fatalf("second reset exit %d", code)
	}
}
