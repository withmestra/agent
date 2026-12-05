// SPDX-License-Identifier: Apache-2.0

// Package layout is the install layout the self-updater and the launcher share, and the launcher's decision
// about which version to start.
//
//	<root>/versions/<version>/mestra-agent   one directory per installed version
//	<root>/current                           symlink to versions/<version>/mestra-agent
//	<root>/update.json                       what the updater and the launcher tell each other
//
// A version directory appears by one rename of a finished staging directory, so a directory under versions/
// with an executable in it is complete. The current link is replaced by renaming a new link over it. Both are
// followed by a flush of the directory, so a power cut leaves the link on a complete version.
//
// The launcher imports this package and little else: it must keep working when everything else is broken.
package layout

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"withmestra.com/agent/protocol"
)

// Names inside the root.
const (
	VersionsDir = "versions"
	CurrentLink = "current"
	// PackagedLink names the version the installed package carries; the package owns it.
	PackagedLink = "packaged"
	RecordFile   = "update.json"
	BinaryName   = "mestra-agent"

	stagePrefix = ".tmp-"
	linkTemp    = ".current-new"
)

// States of the update record.
const (
	StateIdle       = "idle"
	StatePending    = "pending"
	StateGood       = "good"
	StateRolledBack = "rolled_back"
)

// MaxStarts is how many times the launcher starts a new version that has not confirmed itself. The start after
// that rolls back.
const MaxStarts = 3

// Record is update.json. From is the version that was running before the update and To the one installed;
// Attempts counts the launcher's starts of To while the state is pending.
type Record struct {
	State    string `json:"state"`
	From     string `json:"from,omitempty"`
	To       string `json:"to,omitempty"`
	Attempts int    `json:"attempts"`
}

func (r Record) valid() bool {
	switch r.State {
	case StateIdle, StatePending, StateGood, StateRolledBack:
	default:
		return false
	}
	return r.Attempts >= 0 && (r.From == "" || SafeVersion(r.From)) && (r.To == "" || SafeVersion(r.To))
}

// SafeVersion reports whether v may be used as a directory name under versions/: a semver 2.0 string (so only
// letters, digits, dots, hyphens and plus signs), at most 64 bytes.
func SafeVersion(v string) bool {
	if len(v) > 64 {
		return false
	}
	_, err := protocol.CompareVersions(v, v)
	return err == nil
}

// Layout is an install root. Hook, when set, is a test seam called after each file operation with its name; an
// error stops the operation there, as a crash would.
type Layout struct {
	Root string
	Hook func(step string) error
}

func (l Layout) step(name string) error {
	if l.Hook != nil {
		return l.Hook(name)
	}
	return nil
}

// VersionDir is where version v is installed.
func (l Layout) VersionDir(v string) string { return filepath.Join(l.Root, VersionsDir, v) }

// Binary is the executable of version v.
func (l Layout) Binary(v string) string { return filepath.Join(l.VersionDir(v), BinaryName) }

// Complete reports whether version v is installed: its executable exists, is a regular file, is not empty and
// is executable.
func (l Layout) Complete(v string) bool {
	if !SafeVersion(v) {
		return false
	}
	st, err := os.Stat(l.Binary(v))
	return err == nil && st.Mode().IsRegular() && st.Size() > 0 && st.Mode().Perm()&0o111 != 0
}

// Current is the version the current link names. ok is false when there is no link, it does not have the
// shape this package makes, or it names an unsafe version. It does not check that the version is complete.
func (l Layout) Current() (version string, ok bool) {
	return l.linkVersion(CurrentLink)
}

// Packaged returns the version the installed package carries (the packaged link), if there is one. Pruning
// never removes it: the package owns its files.
func (l Layout) Packaged() (version string, ok bool) {
	return l.linkVersion(PackagedLink)
}

// linkVersion reads a link of the form versions/<version>/mestra-agent and returns the version.
func (l Layout) linkVersion(name string) (version string, ok bool) {
	target, err := os.Readlink(filepath.Join(l.Root, name))
	if err != nil {
		return "", false
	}
	rest, found := strings.CutPrefix(filepath.ToSlash(target), VersionsDir+"/")
	if !found {
		return "", false
	}
	v, found := strings.CutSuffix(rest, "/"+BinaryName)
	if !found || !SafeVersion(v) {
		return "", false
	}
	return v, true
}

// Record reads update.json. ok is false when it is missing, unreadable or not a record this package could have
// written.
func (l Layout) Record() (r Record, ok bool) {
	b, err := os.ReadFile(filepath.Join(l.Root, RecordFile))
	if err != nil || len(b) > 4096 {
		return Record{}, false
	}
	if err := json.Unmarshal(b, &r); err != nil || !r.valid() {
		return Record{}, false
	}
	return r, true
}

// WriteRecord replaces update.json atomically.
func (l Layout) WriteRecord(r Record) error {
	if !r.valid() {
		return fmt.Errorf("layout: not a valid update record: %+v", r)
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(l.Root, stagePrefix+RecordFile+"-")
	if err != nil {
		return fmt.Errorf("layout: write %s: %w", RecordFile, err)
	}
	tmp := f.Name()
	_, werr := f.Write(append(b, '\n'))
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		os.Remove(tmp)
		return fmt.Errorf("layout: write %s: %w", RecordFile, werr)
	}
	if err := l.step("record-written"); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(l.Root, RecordFile)); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("layout: write %s: %w", RecordFile, err)
	}
	if err := l.step("record-renamed"); err != nil {
		return err
	}
	return syncDir(l.Root)
}

// Flip points the current link at version v, which must be complete: a new link is made under a temporary
// name and renamed over the old one, so the link always names a whole version.
func (l Layout) Flip(v string) error {
	if !l.Complete(v) {
		return fmt.Errorf("layout: version %q is not installed", v)
	}
	tmp := filepath.Join(l.Root, linkTemp)
	os.Remove(tmp)
	if err := os.Symlink(filepath.Join(VersionsDir, v, BinaryName), tmp); err != nil {
		return fmt.Errorf("layout: link %s: %w", v, err)
	}
	if err := l.step("link-made"); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(l.Root, CurrentLink)); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("layout: link %s: %w", v, err)
	}
	if err := l.step("link-renamed"); err != nil {
		return err
	}
	return syncDir(l.Root)
}

// Best is the highest complete version on disk other than the ones in skip.
func (l Layout) Best(skip ...string) (string, bool) {
	entries, err := os.ReadDir(filepath.Join(l.Root, VersionsDir))
	if err != nil {
		return "", false
	}
	best := ""
	for _, e := range entries {
		v := e.Name()
		if slices.Contains(skip, v) || !l.Complete(v) {
			continue
		}
		if best == "" {
			best = v
			continue
		}
		if c, err := protocol.CompareVersions(v, best); err == nil && c > 0 {
			best = v
		}
	}
	return best, best != ""
}

// Stage is the directory a version is built in before it is installed.
func (l Layout) Stage(v string) string {
	return filepath.Join(l.Root, VersionsDir, stagePrefix+v)
}

// Commit installs the staged version v: it marks the staged executable executable, flushes it, and renames the
// staging directory to the version's name. An older directory of that name is replaced.
func (l Layout) Commit(v string) error {
	if !SafeVersion(v) {
		return fmt.Errorf("layout: %q is not a version", v)
	}
	stage := l.Stage(v)
	bin := filepath.Join(stage, BinaryName)
	if err := os.Chmod(bin, 0o755); err != nil {
		return fmt.Errorf("layout: %w", err)
	}
	if err := syncFile(bin); err != nil {
		return fmt.Errorf("layout: %w", err)
	}
	if err := syncDir(stage); err != nil {
		return fmt.Errorf("layout: %w", err)
	}
	if err := l.step("staged"); err != nil {
		return err
	}
	final := l.VersionDir(v)
	if err := os.RemoveAll(final); err != nil {
		return fmt.Errorf("layout: %w", err)
	}
	if err := os.Rename(stage, final); err != nil {
		return fmt.Errorf("layout: %w", err)
	}
	if err := l.step("installed"); err != nil {
		return err
	}
	return syncDir(filepath.Join(l.Root, VersionsDir))
}

// Prune removes every version directory except the ones in keep, and staging directories left by an
// interrupted install.
func (l Layout) Prune(keep ...string) error {
	dir := filepath.Join(l.Root, VersionsDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	var first error
	for _, e := range entries {
		if slices.Contains(keep, e.Name()) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func syncFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

var errNoVersion = errors.New("layout: no complete version is installed")
