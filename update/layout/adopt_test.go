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

func installVersion(t *testing.T, l Layout, v string) {
	t.Helper()
	if err := os.MkdirAll(l.VersionDir(v), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.Binary(v), []byte("agent "+v), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestAdoptPackaged(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		installed []string // versions on disk
		current   string   // "" for no link; a version to link
		broken    string   // link to a version that is not on disk
		packaged  string
		want      string // version current names afterwards
		moved     bool
	}{
		{name: "fresh install", installed: []string{"1.0.0"}, packaged: "1.0.0", want: "1.0.0", moved: true},
		{name: "newer than current", installed: []string{"1.0.0", "1.1.0"}, current: "1.0.0", packaged: "1.1.0", want: "1.1.0", moved: true},
		{name: "self-updated past the package", installed: []string{"1.0.0", "1.2.0"}, current: "1.2.0", packaged: "1.0.0", want: "1.2.0"},
		{name: "same version", installed: []string{"1.0.0"}, current: "1.0.0", packaged: "1.0.0", want: "1.0.0"},
		{name: "release candidate is older than the release", installed: []string{"1.0.0", "1.0.0-rc.1"}, current: "1.0.0", packaged: "1.0.0-rc.1", want: "1.0.0"},
		{name: "current names a removed version", installed: []string{"1.1.0"}, broken: "1.0.0", packaged: "1.1.0", want: "1.1.0", moved: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			l := Layout{Root: t.TempDir()}
			for _, v := range c.installed {
				installVersion(t, l, v)
			}
			if c.current != "" {
				if err := l.Flip(c.current); err != nil {
					t.Fatal(err)
				}
			}
			if c.broken != "" {
				if err := os.Symlink(filepath.Join(VersionsDir, c.broken, BinaryName), filepath.Join(l.Root, CurrentLink)); err != nil {
					t.Fatal(err)
				}
			}
			moved, err := l.AdoptPackaged(c.packaged)
			if err != nil || moved != c.moved {
				t.Fatalf("moved = %v, err = %v; want moved = %v", moved, err, c.moved)
			}
			if got, ok := l.Current(); !ok || got != c.want {
				t.Fatalf("current = %q (%v), want %q", got, ok, c.want)
			}
		})
	}
}

func TestAdoptPackagedRefusesAnIncompleteVersion(t *testing.T) {
	t.Parallel()
	l := Layout{Root: t.TempDir()}
	if moved, err := l.AdoptPackaged("1.0.0"); err == nil || moved {
		t.Fatalf("moved = %v, err = %v; want an error", moved, err)
	}
}

func TestAdoptPackagedResetsTheRecordWhenItMoves(t *testing.T) {
	t.Parallel()
	l := Layout{Root: t.TempDir()}
	installVersion(t, l, "1.0.0")
	installVersion(t, l, "1.1.0")
	if err := l.Flip("1.0.0"); err != nil {
		t.Fatal(err)
	}
	if err := l.WriteRecord(Record{State: StateRolledBack, From: "1.0.0", To: "0.9.0"}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.AdoptPackaged("1.1.0"); err != nil {
		t.Fatal(err)
	}
	if r, ok := l.Record(); !ok || r.State != StateIdle {
		t.Fatalf("record = %+v (%v), want idle", r, ok)
	}
}
