// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// recorder is a commandRunner that remembers what it was asked to run.
type recorder struct {
	calls []string
	fail  string // a command line that fails
}

func (r *recorder) run(name string, args ...string) error {
	line := join(append([]string{name}, args...))
	r.calls = append(r.calls, line)
	if line == r.fail {
		return errors.New("boom")
	}
	return nil
}

func TestSetupWritesServerAndStartsService(t *testing.T) {
	t.Parallel()
	env := filepath.Join(t.TempDir(), "etc", "agent.env")
	var rec recorder
	var out, errb bytes.Buffer
	code := runSetup([]string{"--server", "https://cms.example.com", "--env-file", env}, &out, &errb, rec.run)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	b, err := os.ReadFile(env)
	if err != nil || string(b) != "MESTRA_AGENT_SERVER=https://cms.example.com\n" {
		t.Fatalf("env file = %q, %v", b, err)
	}
	want := []string{"systemctl enable mestra-agent.service", "systemctl restart mestra-agent.service"}
	if strings.Join(rec.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("ran %q, want %q", rec.calls, want)
	}
	if strings.Contains(strings.Join(rec.calls, " "), "set-default") {
		t.Fatal("the boot target changed without --kiosk")
	}
	if !strings.Contains(out.String(), "boot target was not changed") {
		t.Fatalf("setup did not say it left the boot target alone: %q", out.String())
	}
}

func TestSetupKioskSetsGraphicalTargetAndSaysSo(t *testing.T) {
	t.Parallel()
	env := filepath.Join(t.TempDir(), "agent.env")
	var rec recorder
	var out, errb bytes.Buffer
	code := runSetup([]string{"--server", "https://cms.example.com", "--env-file", env, "--kiosk"}, &out, &errb, rec.run)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if len(rec.calls) == 0 || rec.calls[0] != "systemctl set-default graphical.target" {
		t.Fatalf("ran %q, want set-default first", rec.calls)
	}
	if !strings.Contains(out.String(), "Running: systemctl set-default graphical.target") {
		t.Fatalf("the change was not announced: %q", out.String())
	}
}

func TestSetupRefusals(t *testing.T) {
	t.Parallel()
	for name, args := range map[string][]string{
		"no server":       {},
		"http-less url":   {"--server", "cms.example.com"},
		"url with a path": {"--server", "https://cms.example.com/agent"},
		"extra argument":  {"--server", "https://cms.example.com", "more"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env := filepath.Join(t.TempDir(), "agent.env")
			var rec recorder
			var out, errb bytes.Buffer
			if code := runSetup(append(args, "--env-file", env), &out, &errb, rec.run); code != 2 {
				t.Fatalf("exit %d, want 2", code)
			}
			if _, err := os.Stat(env); err == nil || len(rec.calls) != 0 {
				t.Fatalf("setup changed things on a refusal: %v, ran %q", err, rec.calls)
			}
		})
	}
}

func TestSetupReplacesTheFileAndReportsAFailingCommand(t *testing.T) {
	t.Parallel()
	env := filepath.Join(t.TempDir(), "agent.env")
	if err := os.WriteFile(env, []byte("MESTRA_AGENT_SERVER=https://old.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := recorder{fail: "systemctl restart mestra-agent.service"}
	var out, errb bytes.Buffer
	if code := runSetup([]string{"--server", "https://new.example.com", "--env-file", env}, &out, &errb, rec.run); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if b, _ := os.ReadFile(env); string(b) != "MESTRA_AGENT_SERVER=https://new.example.com\n" {
		t.Fatalf("env file = %q", b)
	}
	if !strings.Contains(errb.String(), "systemctl restart mestra-agent.service") {
		t.Fatalf("stderr %q does not name the failing command", errb.String())
	}
	if st, _ := os.Stat(env); st.Mode().Perm() != 0o644 {
		t.Fatalf("env file mode = %v", st.Mode().Perm())
	}
}

// setup changes only the server line: a proxy and comments the operator put in the file stay.
func TestSetupKeepsTheOtherLines(t *testing.T) {
	t.Parallel()
	env := filepath.Join(t.TempDir(), "agent.env")
	old := "# site proxy\nHTTPS_PROXY=http://proxy.lan:3128\nMESTRA_AGENT_SERVER=https://old.example.com\nNO_PROXY=127.0.0.1,localhost\n"
	if err := os.WriteFile(env, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	var rec recorder
	var out, errb bytes.Buffer
	if code := runSetup([]string{"--server", "https://new.example.com", "--env-file", env}, &out, &errb, rec.run); code != 0 {
		t.Fatalf("exit %d; stderr %s", code, errb.String())
	}
	want := "# site proxy\nHTTPS_PROXY=http://proxy.lan:3128\nNO_PROXY=127.0.0.1,localhost\nMESTRA_AGENT_SERVER=https://new.example.com\n"
	if b, _ := os.ReadFile(env); string(b) != want {
		t.Fatalf("env file\n got %q\nwant %q", b, want)
	}
}
