// SPDX-License-Identifier: Apache-2.0

package state

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type doc struct {
	N int    `json:"n"`
	S string `json:"s"`
}

// Not parallel: it sets the package-level afterWriteHook.
func TestWriteJSONAtomic(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	d, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.WriteJSON("a.json", doc{1, "old"}); err != nil {
		t.Fatal(err)
	}

	crash := errors.New("power cut")
	afterWriteHook = func() error { return crash }
	err = d.WriteJSON("a.json", doc{2, "new"})
	afterWriteHook = nil
	if !errors.Is(err, crash) {
		t.Fatalf("want crash error, got %v", err)
	}

	var got doc
	ok, err := d.ReadJSON("a.json", &got)
	if err != nil || !ok || got != (doc{1, "old"}) {
		t.Fatalf("old file not intact: %v %v %+v", ok, err, got)
	}
	// The crash left a temp file, which must not be mistaken for state.
	if n := countTemp(t, root); n != 1 {
		t.Fatalf("expected 1 leftover temp file, got %d", n)
	}
	es, _ := os.ReadDir(root)
	for _, e := range es {
		if tempName.MatchString(e.Name()) {
			if !strings.HasPrefix(e.Name(), ".tmp-a.json-") {
				t.Fatalf("unexpected temp name %s", e.Name())
			}
			if ok, _ := d.ReadJSON(e.Name(), &doc{}); !ok {
				t.Fatal("leftover temp file should exist on disk but never under a state name")
			}
		}
	}

	// Reopening cleans it up and the old file still reads.
	d, err = Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if n := countTemp(t, root); n != 0 {
		t.Fatalf("temp file survived Open: %d", n)
	}
	if ok, err := d.ReadJSON("a.json", &got); err != nil || !ok || got.S != "old" {
		t.Fatalf("after reopen: %v %v %+v", ok, err, got)
	}

	// A normal write replaces the file and leaves nothing behind.
	if err := d.WriteJSON("a.json", doc{3, "newer"}); err != nil {
		t.Fatal(err)
	}
	if ok, err := d.ReadJSON("a.json", &got); err != nil || !ok || got != (doc{3, "newer"}) {
		t.Fatalf("replace: %v %v %+v", ok, err, got)
	}
	if n := countTemp(t, root); n != 0 {
		t.Fatalf("temp files after clean write: %d", n)
	}
}

func countTemp(t *testing.T, root string) int {
	t.Helper()
	es, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range es {
		if strings.HasPrefix(e.Name(), tempPrefix) {
			n++
		}
	}
	return n
}

func TestReadJSONMissingAndCorrupt(t *testing.T) {
	t.Parallel()
	d, err := Open(filepath.Join(t.TempDir(), "nested", "state"))
	if err != nil {
		t.Fatal(err)
	}
	var v doc
	if ok, err := d.ReadJSON("none.json", &v); ok || err != nil {
		t.Fatalf("missing: %v %v", ok, err)
	}
	if err := os.WriteFile(d.Path("bad.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReadJSON("bad.json", &v); err == nil {
		t.Fatal("corrupt JSON should be an error")
	}
}

func TestNamesStayInside(t *testing.T) {
	t.Parallel()
	d, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := d.WriteJSON("../x.json", 1); err == nil {
		t.Fatal("escaping name accepted")
	}
	var v int
	if _, err := d.ReadJSON("../x.json", &v); err == nil {
		t.Fatal("escaping name accepted on read")
	}
	if err := d.WriteJSON(filepath.Join("sub", "x.json"), 7); err != nil {
		t.Fatal(err)
	}
	if ok, err := d.ReadJSON(filepath.Join("sub", "x.json"), &v); err != nil || !ok || v != 7 {
		t.Fatalf("nested: %v %v %d", ok, err, v)
	}
}

func TestPathJoins(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	d, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := d.Path("apps", "x"), filepath.Join(root, "apps", "x"); got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestOpenCleansOnlyOwnTempFiles(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	mk := func(rel string) string {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	gone := []string{mk(".tmp-a.json-123"), mk("sub/.tmp-b.json-9")}
	kept := []string{
		mk("apps/x/.tmp-bundle-1"), mk("cache/.tmp-dl-2"), mk("store/.tmp-y-3"),
		mk(".tmp-notours"), mk(".tmp-user-file.txt"), mk("sub/deep/.tmp-c.json-4"),
	}
	if _, err := Open(root); err != nil {
		t.Fatal(err)
	}
	for _, p := range gone {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s survived", p)
		}
	}
	for _, p := range kept {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s removed", p)
		}
	}
}

func TestOpenTightensMode(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("no unix modes")
	}
	root := filepath.Join(t.TempDir(), "s")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(root); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(root)
	if m := fi.Mode().Perm(); m != 0o700 {
		t.Fatalf("mode %o, want 700", m)
	}
}
