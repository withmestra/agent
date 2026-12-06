// SPDX-License-Identifier: Apache-2.0

//go:build !windows

// The launcher starts the current version through its symlink and exec; it ships only for Linux (README,
// Platforms).

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"withmestra.com/agent/update/layout"
)

// fakeExec records what the launcher would have started.
type fakeExec struct {
	path string
	argv []string
	env  []string
	fail error
}

func (f *fakeExec) run(path string, argv, env []string) error {
	f.path, f.argv, f.env = path, argv, env
	return f.fail
}

// install makes a complete version out of a tiny file: the launcher only needs a path to hand to exec.
func install(t *testing.T, l layout.Layout, v string) {
	t.Helper()
	if err := os.MkdirAll(l.VersionDir(v), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.Binary(v), []byte("agent "+v), 0o755); err != nil {
		t.Fatal(err)
	}
}

// pendingRoot has 1.0.0 (good) and 1.1.0 (just installed, current, pending).
func pendingRoot(t *testing.T) layout.Layout {
	t.Helper()
	l := layout.Layout{Root: t.TempDir()}
	install(t, l, "1.0.0")
	install(t, l, "1.1.0")
	if err := l.Flip("1.1.0"); err != nil {
		t.Fatal(err)
	}
	if err := l.WriteRecord(layout.Record{State: layout.StatePending, From: "1.0.0", To: "1.1.0"}); err != nil {
		t.Fatal(err)
	}
	return l
}

func start(t *testing.T, l layout.Layout, args ...string) (*fakeExec, int, string) {
	t.Helper()
	f := &fakeExec{}
	var stderr bytes.Buffer
	code := launch(l.Root, args, []string{"A=b"}, f.run, &stderr)
	return f, code, stderr.String()
}

func TestVersionThatNeverConfirmsIsRolledBackAfterThreeStarts(t *testing.T) {
	t.Parallel()
	l := pendingRoot(t)
	for i := 1; i <= layout.MaxStarts; i++ {
		f, _, _ := start(t, l, "run")
		if f.path != l.Binary("1.1.0") {
			t.Fatalf("start %d runs %s", i, f.path)
		}
		if rec, _ := l.Record(); rec.Attempts != i || rec.State != layout.StatePending {
			t.Fatalf("after start %d: %+v", i, rec)
		}
	}
	f, _, _ := start(t, l, "run")
	if f.path != l.Binary("1.0.0") {
		t.Fatalf("start 4 runs %s, want the old version", f.path)
	}
	if v, _ := l.Current(); v != "1.0.0" {
		t.Errorf("current = %q", v)
	}
	if rec, _ := l.Record(); rec.State != layout.StateRolledBack || rec.To != "1.1.0" || rec.From != "1.0.0" {
		t.Errorf("record = %+v", rec)
	}
	// It stays on the old version from then on.
	for range 3 {
		if f, _, _ := start(t, l); f.path != l.Binary("1.0.0") {
			t.Fatalf("later start runs %s", f.path)
		}
	}
}

func TestVersionThatConfirmsStaysAndIsNotCounted(t *testing.T) {
	t.Parallel()
	l := pendingRoot(t)
	start(t, l)
	start(t, l)
	rec, _ := l.Record()
	rec.State = layout.StateGood // what ConfirmHealthy writes
	if err := l.WriteRecord(rec); err != nil {
		t.Fatal(err)
	}
	for range 10 {
		if f, _, _ := start(t, l); f.path != l.Binary("1.1.0") {
			t.Fatalf("runs %s", f.path)
		}
	}
	if got, _ := l.Record(); got.State != layout.StateGood || got.Attempts != 2 {
		t.Errorf("record = %+v", got)
	}
}

func TestInstantCrashesRollBack(t *testing.T) {
	t.Parallel()
	// A build that cannot even be executed: exec fails, the launcher exits, the service restarts it. The attempts
	// still climb, because they are counted before the exec.
	l := pendingRoot(t)
	for i := 1; i <= layout.MaxStarts; i++ {
		f := &fakeExec{fail: errors.New("exec format error")}
		var stderr bytes.Buffer
		if code := launch(l.Root, nil, nil, f.run, &stderr); code != 1 || !strings.Contains(stderr.String(), "exec format error") {
			t.Fatalf("start %d: code %d, %q", i, code, stderr.String())
		}
	}
	if f, _, _ := start(t, l); f.path != l.Binary("1.0.0") {
		t.Fatalf("runs %s after %d failed starts", f.path, layout.MaxStarts)
	}
}

func TestMissingOrCorruptRecordRunsCurrentAsIs(t *testing.T) {
	t.Parallel()
	for name, content := range map[string]*string{
		"missing": nil, "corrupt": ptrTo("{not json"), "empty": ptrTo(""), "wrong state": ptrTo(`{"state":"pending","to":"../../x"}`),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := pendingRoot(t)
			os.Remove(filepath.Join(l.Root, layout.RecordFile))
			if content != nil {
				os.WriteFile(filepath.Join(l.Root, layout.RecordFile), []byte(*content), 0o600)
			}
			for range 5 {
				if f, _, _ := start(t, l); f.path != l.Binary("1.1.0") {
					t.Fatalf("runs %s", f.path)
				}
			}
			if v, _ := l.Current(); v != "1.1.0" {
				t.Errorf("current = %q", v)
			}
		})
	}
}

func ptrTo(s string) *string { return &s }

func TestBrokenCurrentFallsBackToTheHighestCompleteVersion(t *testing.T) {
	t.Parallel()
	for name, break_ := range map[string]func(l layout.Layout){
		"no link": func(l layout.Layout) { os.Remove(filepath.Join(l.Root, layout.CurrentLink)) },
		"dangling": func(l layout.Layout) {
			os.Remove(filepath.Join(l.Root, layout.CurrentLink))
			os.Symlink("versions/9.9.9/mestra-agent", filepath.Join(l.Root, layout.CurrentLink))
		},
		"truncated binary": func(l layout.Layout) { os.WriteFile(l.Binary("1.2.0"), nil, 0o755) },
		"not executable":   func(l layout.Layout) { os.Chmod(l.Binary("1.2.0"), 0o644) },
		"foreign link": func(l layout.Layout) {
			os.Remove(filepath.Join(l.Root, layout.CurrentLink))
			os.Symlink("/bin/sh", filepath.Join(l.Root, layout.CurrentLink))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := layout.Layout{Root: t.TempDir()}
			install(t, l, "1.0.0")
			install(t, l, "1.1.0")
			install(t, l, "1.2.0")
			if err := l.Flip("1.2.0"); err != nil {
				t.Fatal(err)
			}
			break_(l)
			want := "1.1.0"
			if name == "no link" || name == "dangling" || name == "foreign link" {
				want = "1.2.0"
			}
			f, code, stderr := start(t, l)
			if f.path != l.Binary(want) {
				t.Fatalf("runs %s, want %s (code %d, %s)", f.path, want, code, stderr)
			}
			if v, ok := l.Current(); !ok || v != want {
				t.Errorf("the link was not repaired: %q", v)
			}
		})
	}
}

func TestNothingInstalledIsAnError(t *testing.T) {
	t.Parallel()
	f, code, stderr := start(t, layout.Layout{Root: t.TempDir()})
	if code != 1 || f.path != "" || !strings.Contains(stderr, "no agent is installed") {
		t.Errorf("code %d, path %q, %q", code, f.path, stderr)
	}
}

func TestArgumentsAndEnvironmentPassThrough(t *testing.T) {
	t.Parallel()
	l := pendingRoot(t)
	f, _, _ := start(t, l, "run", "--state", "/var/lib/x")
	want := []string{l.Binary("1.1.0"), "run", "--state", "/var/lib/x"}
	if !slices.Equal(f.argv, want) || !slices.Equal(f.env, []string{"A=b"}) {
		t.Errorf("argv %q, env %q", f.argv, f.env)
	}
}

func TestUnwritableRecordStillStarts(t *testing.T) {
	t.Parallel()
	l := pendingRoot(t)
	if os.Geteuid() == 0 {
		t.Skip("root can write anywhere")
	}
	os.Chmod(l.Root, 0o555)
	t.Cleanup(func() { os.Chmod(l.Root, 0o755) })
	f, code, stderr := start(t, l)
	if f.path != l.Binary("1.1.0") || !strings.Contains(stderr, "mestra-agent-launch:") {
		t.Errorf("path %q, code %d, %q", f.path, code, stderr)
	}
}

func TestCrashDuringRollbackStillLeavesACompleteCurrent(t *testing.T) {
	t.Parallel()
	for _, crashAt := range []int{1, 2, 3, 4} {
		t.Run(fmt.Sprint("crash at operation ", crashAt), func(t *testing.T) {
			t.Parallel()
			l := pendingRoot(t)
			rec, _ := l.Record()
			rec.Attempts = layout.MaxStarts
			l.WriteRecord(rec)

			n := 0
			crashing := layout.Layout{Root: l.Root, Hook: func(string) error {
				if n++; n == crashAt {
					return errors.New("crash")
				}
				return nil
			}}
			crashing.Prepare() // dies part way, problems are reported and ignored

			v, ok := l.Current()
			if !ok || !l.Complete(v) {
				t.Fatalf("current %q is not complete", v)
			}
			// The next start, with no crash, ends up on the old version and settles.
			var last string
			for range 3 {
				f, _, _ := start(t, l)
				last = f.path
			}
			if last != l.Binary("1.0.0") {
				// A crash before the flip leaves the bad version current, with its attempts intact: the next
				// start rolls back.
				t.Errorf("settled on %s", last)
			}
		})
	}
}

func TestRolledBackVersionIsNeverChosenToRepairABrokenLink(t *testing.T) {
	t.Parallel()
	l := layout.Layout{Root: t.TempDir()}
	install(t, l, "1.0.0")
	install(t, l, "1.1.0") // the bad one: complete on disk, highest
	if err := l.WriteRecord(layout.Record{State: layout.StateRolledBack, From: "1.0.0", To: "1.1.0", Attempts: 3}); err != nil {
		t.Fatal(err)
	}
	if f, _, _ := start(t, l); f.path != l.Binary("1.0.0") {
		t.Fatalf("runs %s", f.path)
	}
	if v, _ := l.Current(); v != "1.0.0" {
		t.Errorf("current = %q", v)
	}
}
