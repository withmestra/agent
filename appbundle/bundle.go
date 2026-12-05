// SPDX-License-Identifier: Apache-2.0

// Package appbundle installs the zipped HTML app a server hands to a device.
//
// A bundle is downloaded with a verified, resumable transfer, unpacked into a
// scratch directory, checked, and only then renamed to apps/<sha256>/ and made
// current by an atomic write of apps/current.json. At every moment the
// current bundle is a complete directory, so a power cut during an install
// leaves the previous version playing. The store keeps the current bundle and
// the last one marked good, and deletes the rest.
package appbundle

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"

	"withmestra.com/agent/internal/fetch"
	"withmestra.com/agent/protocol"
	"withmestra.com/agent/state"
)

const (
	// MaxBytes is the most an unpacked bundle may hold.
	MaxBytes = 512 << 20
	// MaxFiles is the most entries a bundle may contain.
	MaxFiles = 20000

	metaFile    = "apps/current.json"
	unpackStem  = ".unpack-"
	downloadExt = ".zip"
)

var shaDir = regexp.MustCompile(`^[0-9a-f]{64}$`)

// hook is a test seam called after each step of an install, named by step
// ("downloaded", "unpacked", "placed", "switched"). A non-nil error aborts the
// install at that point, as a crash would.
var hook func(step string) error

func step(name string) error {
	if hook != nil {
		return hook(name)
	}
	return nil
}

// ref names an installed bundle.
type ref struct {
	SHA256  string `json:"sha256"`
	Version string `json:"version,omitempty"`
}

// meta is the content of apps/current.json.
type meta struct {
	Current *ref `json:"current,omitempty"`
	Good    *ref `json:"good,omitempty"`
}

// Store is the set of installed bundles under the state directory's apps/.
type Store struct {
	state  *state.Dir
	client *http.Client
	root   string

	maxBytes int64
	maxFiles int

	mu sync.Mutex
}

// NewStore opens the store, removing scratch files an interrupted install
// left behind. Partial downloads are kept so the next install can resume them.
func NewStore(d *state.Dir, client *http.Client) (*Store, error) {
	s := &Store{state: d, client: client, root: d.Path("apps"), maxBytes: MaxBytes, maxFiles: MaxFiles}
	if err := os.MkdirAll(s.root, 0o700); err != nil {
		return nil, fmt.Errorf("appbundle: %w", err)
	}
	es, err := os.ReadDir(s.root)
	if err != nil {
		return nil, fmt.Errorf("appbundle: %w", err)
	}
	for _, e := range es {
		n := e.Name()
		if strings.HasPrefix(n, unpackStem) || strings.HasPrefix(n, ".tmp-") || strings.HasSuffix(n, downloadExt) {
			os.RemoveAll(filepath.Join(s.root, n))
		}
	}
	return s, nil
}

func (s *Store) load() meta {
	var m meta
	// An unreadable file is the same as no bundle: the agent reinstalls from the config.
	if _, err := s.state.ReadJSON(metaFile, &m); err != nil {
		return meta{}
	}
	return m
}

func (s *Store) dirOf(sha string) string { return filepath.Join(s.root, sha) }

func (s *Store) complete(r *ref) bool {
	if r == nil || !shaDir.MatchString(r.SHA256) {
		return false
	}
	st, err := os.Stat(filepath.Join(s.dirOf(r.SHA256), "index.html"))
	return err == nil && st.Mode().IsRegular()
}

// Current returns the directory and version of the bundle to serve, or empty
// strings when none is installed.
func (s *Store) Current() (dir string, version string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.load()
	if !s.complete(m.Current) {
		return "", ""
	}
	return s.dirOf(m.Current.SHA256), m.Current.Version
}

// Install makes the bundle described by app the current one and returns its
// directory. A bundle already on disk is not downloaded again.
func (s *Store) Install(ctx context.Context, app protocol.App) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if app.Kind != protocol.AppBundle {
		return "", fmt.Errorf("appbundle: app kind %q is not a bundle", app.Kind)
	}
	if err := app.Validate(); err != nil {
		return "", fmt.Errorf("appbundle: %w", err)
	}
	target := &ref{SHA256: app.SHA256, Version: app.Version}
	final := s.dirOf(app.SHA256)
	if !s.complete(target) {
		if err := s.fetchAndPlace(ctx, app, final); err != nil {
			return "", err
		}
	}
	m := s.load()
	m.Current = target
	if err := s.state.WriteJSON(metaFile, m); err != nil {
		return "", fmt.Errorf("appbundle: %w", err)
	}
	if err := step("switched"); err != nil {
		return "", err
	}
	s.prune(m)
	return final, nil
}

func (s *Store) fetchAndPlace(ctx context.Context, app protocol.App, final string) error {
	// A directory without index.html is debris from an older bug; replace it.
	os.RemoveAll(final)
	zipPath := filepath.Join(s.root, app.SHA256+downloadExt)
	os.Remove(zipPath)
	if _, _, err := fetch.Download(ctx, s.client, app.URL, zipPath, app.SHA256, app.Size); err != nil {
		return fmt.Errorf("appbundle: %w", err)
	}
	defer os.Remove(zipPath)
	if st, err := os.Stat(zipPath); err != nil || st.Size() != app.Size {
		return fmt.Errorf("appbundle: downloaded bundle is not %d bytes", app.Size)
	}
	if err := step("downloaded"); err != nil {
		return err
	}
	scratch, err := os.MkdirTemp(s.root, unpackStem+"*")
	if err != nil {
		return fmt.Errorf("appbundle: %w", err)
	}
	if err := unzip(zipPath, scratch, s.maxBytes, s.maxFiles); err != nil {
		os.RemoveAll(scratch)
		return fmt.Errorf("appbundle: %w", err)
	}
	if st, err := os.Stat(filepath.Join(scratch, "index.html")); err != nil || !st.Mode().IsRegular() {
		os.RemoveAll(scratch)
		return errors.New("appbundle: bundle has no index.html at its root")
	}
	if err := step("unpacked"); err != nil {
		return err
	}
	if err := os.Chmod(scratch, 0o755); err != nil {
		os.RemoveAll(scratch)
		return fmt.Errorf("appbundle: %w", err)
	}
	if err := os.Rename(scratch, final); err != nil {
		os.RemoveAll(scratch)
		return fmt.Errorf("appbundle: %w", err)
	}
	if err := syncDir(s.root); err != nil {
		return fmt.Errorf("appbundle: %w", err)
	}
	return step("placed")
}

// MarkGood records that the bundle with this hash played well; it becomes the
// version Rollback returns to.
func (s *Store) MarkGood(sha string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.load()
	var r *ref
	switch {
	case m.Current != nil && m.Current.SHA256 == sha:
		r = m.Current
	case m.Good != nil && m.Good.SHA256 == sha:
		r = m.Good
	default:
		r = &ref{SHA256: sha}
	}
	if !s.complete(r) {
		return fmt.Errorf("appbundle: no installed bundle %q", sha)
	}
	m.Good = r
	if err := s.state.WriteJSON(metaFile, m); err != nil {
		return fmt.Errorf("appbundle: %w", err)
	}
	s.prune(m)
	return nil
}

// Rollback makes the last good bundle current again. It reports false, with
// no error, when there is no good bundle other than the current one.
func (s *Store) Rollback() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.load()
	if !s.complete(m.Good) || (m.Current != nil && m.Current.SHA256 == m.Good.SHA256) {
		return false, nil
	}
	m.Current = m.Good
	if err := s.state.WriteJSON(metaFile, m); err != nil {
		return false, fmt.Errorf("appbundle: %w", err)
	}
	s.prune(m)
	return true, nil
}

// prune deletes every bundle, download and scratch file except the current
// and last good bundles. Best effort: a leftover is retried next time.
func (s *Store) prune(m meta) {
	keep := map[string]bool{"current.json": true}
	for _, r := range []*ref{m.Current, m.Good} {
		if r != nil {
			keep[r.SHA256] = true
		}
	}
	es, err := os.ReadDir(s.root)
	if err != nil {
		return
	}
	for _, e := range es {
		if !keep[e.Name()] {
			os.RemoveAll(filepath.Join(s.root, e.Name()))
		}
	}
}

// cleanName checks one zip entry name and returns it without a trailing slash.
func cleanName(name string) (string, error) {
	n := strings.TrimSuffix(name, "/")
	if n == "" || strings.ContainsAny(n, "\\\x00") || strings.HasPrefix(n, "/") {
		return "", fmt.Errorf("unsafe entry name %q", name)
	}
	for _, seg := range strings.Split(n, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("unsafe entry name %q", name)
		}
	}
	return path.Clean(n), nil
}

// unzip extracts the archive at src into dst. It refuses entries that are not
// plain files or directories, names that could leave dst, duplicate names, and
// archives over the limits, which are counted on the bytes actually written.
func unzip(src, dst string, maxBytes int64, maxFiles int) error {
	zr, err := zip.OpenReader(src)
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	defer zr.Close()
	if len(zr.File) > maxFiles {
		return fmt.Errorf("bundle has more than %d entries", maxFiles)
	}
	seen := make(map[string]bool, len(zr.File))
	var total int64
	for _, f := range zr.File {
		name, err := cleanName(f.Name)
		if err != nil {
			return err
		}
		if seen[name] {
			return fmt.Errorf("duplicate entry %q", f.Name)
		}
		seen[name] = true
		isDir := strings.HasSuffix(f.Name, "/")
		if t := f.Mode().Type(); t != 0 && !(isDir && t == fs.ModeDir) {
			return fmt.Errorf("entry %q is not a regular file or directory", f.Name)
		}
		out := filepath.Join(dst, filepath.FromSlash(name))
		if isDir {
			if err := os.MkdirAll(out, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return err
		}
		n, err := extract(f, out, maxBytes-total)
		total += n
		if err != nil {
			return fmt.Errorf("entry %q: %w", f.Name, err)
		}
	}
	return nil
}

// extract writes one file, writing at most budget bytes.
func extract(f *zip.File, out string, budget int64) (int64, error) {
	rc, err := f.Open()
	if err != nil {
		return 0, err
	}
	defer rc.Close()
	w, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(w, io.LimitReader(rc, budget+1))
	if err == nil && n > budget {
		err = errors.New("bundle is larger than the size limit once unpacked")
	}
	if err == nil {
		err = w.Sync()
	}
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	return n, err
}

func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
