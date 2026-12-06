// SPDX-License-Identifier: Apache-2.0

//go:build !windows

// The install layout is Linux only (README, Platforms): a symlinked current version, executable bits and
// directory flushes, which Windows does not have. Only the Linux agent and launcher use it.

package layout

import (
	"os"
	"path/filepath"
	"testing"
)

func put(t *testing.T, l Layout, v string) {
	t.Helper()
	if err := os.MkdirAll(l.VersionDir(v), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.Binary(v), []byte("agent "+v), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestSafeVersion(t *testing.T) {
	t.Parallel()
	for v, want := range map[string]bool{
		"0.1.0": true, "1.2.3-rc.1": true, "1.0.0+build5": true,
		"": false, ".": false, "..": false, "../1.0.0": false, "1.0.0/../x": false, "v1.0.0": false, "1.0": false,
		"1.0.0\x00": false, "/etc": false, "1.0.0-" + string(make([]byte, 70)): false,
	} {
		if got := SafeVersion(v); got != want {
			t.Errorf("SafeVersion(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestCompleteNeedsAnExecutableFile(t *testing.T) {
	t.Parallel()
	l := Layout{Root: t.TempDir()}
	put(t, l, "1.0.0")
	if !l.Complete("1.0.0") {
		t.Fatal("a whole version is not complete")
	}
	os.Chmod(l.Binary("1.0.0"), 0o644)
	if l.Complete("1.0.0") {
		t.Error("a file that cannot run is complete")
	}
	os.WriteFile(l.Binary("1.0.0"), nil, 0o755)
	if l.Complete("1.0.0") {
		t.Error("an empty file is complete")
	}
	if l.Complete("1.0.1") || l.Complete("../x") {
		t.Error("missing or unsafe versions are complete")
	}
}

func TestRecordRoundTripAndCorruption(t *testing.T) {
	t.Parallel()
	l := Layout{Root: t.TempDir()}
	if _, ok := l.Record(); ok {
		t.Fatal("record from nothing")
	}
	want := Record{State: StatePending, From: "1.0.0", To: "1.1.0", Attempts: 2}
	if err := l.WriteRecord(want); err != nil {
		t.Fatal(err)
	}
	if got, ok := l.Record(); !ok || got != want {
		t.Fatalf("Record = %+v, %v", got, ok)
	}
	for name, content := range map[string]string{
		"garbage": "{{{", "empty": "", "unknown state": `{"state":"weird"}`,
		"unsafe version": `{"state":"pending","from":"../x","to":"1.0.0"}`, "negative attempts": `{"state":"pending","attempts":-1}`,
	} {
		os.WriteFile(filepath.Join(l.Root, RecordFile), []byte(content), 0o600)
		if _, ok := l.Record(); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := l.WriteRecord(Record{State: "weird"}); err == nil {
		t.Error("wrote an invalid record")
	}
}

func TestCurrentParsesOnlyOurLinks(t *testing.T) {
	t.Parallel()
	l := Layout{Root: t.TempDir()}
	put(t, l, "1.0.0")
	if _, ok := l.Current(); ok {
		t.Fatal("current without a link")
	}
	link := filepath.Join(l.Root, CurrentLink)
	for target, want := range map[string]string{
		"versions/1.0.0/mestra-agent":   "1.0.0",
		"/etc/passwd":                   "",
		"versions/../../x/mestra-agent": "",
		"versions/1.0.0/other":          "",
		"versions/a/b/mestra-agent":     "",
	} {
		os.Remove(link)
		os.Symlink(target, link)
		if got, ok := l.Current(); got != want || ok != (want != "") {
			t.Errorf("Current for %q = %q, %v", target, got, ok)
		}
	}
}

func TestFlipRefusesIncompleteVersion(t *testing.T) {
	t.Parallel()
	l := Layout{Root: t.TempDir()}
	put(t, l, "1.0.0")
	if err := l.Flip("1.0.0"); err != nil {
		t.Fatal(err)
	}
	if err := l.Flip("2.0.0"); err == nil {
		t.Error("flipped to a version that is not there")
	}
	if v, _ := l.Current(); v != "1.0.0" {
		t.Errorf("current = %q", v)
	}
}

func TestBestIsTheHighestCompleteVersion(t *testing.T) {
	t.Parallel()
	l := Layout{Root: t.TempDir()}
	put(t, l, "1.9.0")
	put(t, l, "1.10.0")
	put(t, l, "1.10.0-rc.1")
	put(t, l, "2.0.0")
	os.Chmod(l.Binary("2.0.0"), 0o644)   // incomplete
	os.MkdirAll(l.Stage("3.0.0"), 0o755) // staging, not a version
	os.WriteFile(filepath.Join(l.Stage("3.0.0"), BinaryName), []byte("x"), 0o755)
	os.MkdirAll(filepath.Join(l.Root, VersionsDir, "junk"), 0o755)
	if v, ok := l.Best(); !ok || v != "1.10.0" {
		t.Errorf("Best = %q, %v", v, ok)
	}
	if v, ok := l.Best("1.10.0"); !ok || v != "1.10.0-rc.1" {
		t.Errorf("Best skipping = %q, %v", v, ok)
	}
	if _, ok := (Layout{Root: t.TempDir()}).Best(); ok {
		t.Error("Best in an empty root")
	}
}

func TestDecide(t *testing.T) {
	t.Parallel()
	pend := func(n int) Record { return Record{State: StatePending, From: "1.0.0", To: "1.1.0", Attempts: n} }
	cases := []struct {
		name string
		f    Facts
		want Plan
	}{
		{"no record runs current", Facts{Current: "1.0.0", CurrentOK: true}, Plan{Run: "1.0.0"}},
		{"good record runs current", Facts{HaveRec: true, Rec: Record{State: StateGood, To: "1.1.0"}, Current: "1.1.0", CurrentOK: true}, Plan{Run: "1.1.0"}},
		{"first start of a pending update", Facts{HaveRec: true, Rec: pend(0), Current: "1.1.0", CurrentOK: true},
			Plan{Run: "1.1.0", Write: ptr(pend(1))}},
		{"third start still runs it", Facts{HaveRec: true, Rec: pend(2), Current: "1.1.0", CurrentOK: true, FromOK: true},
			Plan{Run: "1.1.0", Write: ptr(pend(3))}},
		{"fourth start rolls back", Facts{HaveRec: true, Rec: pend(3), Current: "1.1.0", CurrentOK: true, FromOK: true},
			Plan{Run: "1.0.0", Flip: "1.0.0", Write: &Record{State: StateRolledBack, From: "1.0.0", To: "1.1.0", Attempts: 3}}},
		{"rolls back to best when from is gone", Facts{HaveRec: true, Rec: pend(3), Current: "1.1.0", CurrentOK: true, Best: "0.9.0", BestOK: true},
			Plan{Run: "0.9.0", Flip: "0.9.0", Write: &Record{State: StateRolledBack, From: "1.0.0", To: "1.1.0", Attempts: 3}}},
		{"nothing to roll back to keeps running", Facts{HaveRec: true, Rec: pend(3), Current: "1.1.0", CurrentOK: true}, Plan{Run: "1.1.0"}},
		{"stale pending with the old version current", Facts{HaveRec: true, Rec: pend(0), Current: "1.0.0", CurrentOK: true}, Plan{Run: "1.0.0"}},
		{"broken current is repaired", Facts{Best: "1.0.0", BestOK: true}, Plan{Run: "1.0.0", Flip: "1.0.0"}},
		{"broken current under a pending update counts as a rollback", Facts{HaveRec: true, Rec: pend(1), Best: "1.0.0", BestOK: true},
			Plan{Run: "1.0.0", Flip: "1.0.0", Write: &Record{State: StateRolledBack, From: "1.0.0", To: "1.1.0", Attempts: 1}}},
		{"nothing installed", Facts{}, Plan{}},
	}
	for _, c := range cases {
		got := Decide(c.f)
		if got.Run != c.want.Run || got.Flip != c.want.Flip || (got.Write == nil) != (c.want.Write == nil) ||
			(got.Write != nil && *got.Write != *c.want.Write) {
			t.Errorf("%s: got %+v (write %v), want %+v (write %v)", c.name, got, deref(got.Write), c.want, deref(c.want.Write))
		}
	}
}

func ptr(r Record) *Record { return &r }

func deref(r *Record) any {
	if r == nil {
		return nil
	}
	return *r
}

func TestBrokenLinkPerRecordState(t *testing.T) {
	t.Parallel()
	for state, want := range map[string]string{
		StateGood: "1.1.0", StateIdle: "1.1.0", StatePending: "1.0.0", StateRolledBack: "1.0.0",
	} {
		t.Run(state, func(t *testing.T) {
			t.Parallel()
			l := Layout{Root: t.TempDir()}
			put(t, l, "1.0.0")
			put(t, l, "1.1.0")
			if err := l.WriteRecord(Record{State: state, From: "1.0.0", To: "1.1.0"}); err != nil {
				t.Fatal(err)
			}
			path, problems := l.Prepare() // no current link
			if path != l.Binary(want) || len(problems) != 0 {
				t.Errorf("runs %s (%v), want %s", path, problems, want)
			}
		})
	}
	// Good, and 1.1.0 is the only version: it still runs.
	l := Layout{Root: t.TempDir()}
	put(t, l, "1.1.0")
	l.WriteRecord(Record{State: StateGood, From: "1.0.0", To: "1.1.0"})
	if path, _ := l.Prepare(); path != l.Binary("1.1.0") {
		t.Errorf("only version: runs %q", path)
	}
}
