// Package state keeps the agent's files in one directory.
//
// Every file is replaced atomically: the new content is written to a
// temporary file in the same directory, flushed to disk, and renamed over the
// old file, so a power cut leaves either the old file or the new one, never a
// half-written mix. Temporary files left behind by a crash are removed the
// next time the directory is opened.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const tempPrefix = ".tmp-"

// afterWriteHook is a test seam. It runs after the temporary file is written
// and flushed and before it is renamed into place. A non-nil error aborts the
// write and leaves the temporary file behind, as a crash would.
var afterWriteHook func() error

// Dir is the agent's state directory.
type Dir struct {
	path string
}

// Open returns the state directory at path, creating it (mode 0700) if it is
// missing and removing temporary files left by an interrupted write.
func Open(path string) (*Dir, error) {
	if path == "" {
		return nil, errors.New("state: empty directory path")
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return nil, fmt.Errorf("state: create %s: %w", path, err)
	}
	d := &Dir{path: path}
	if err := d.cleanTemp(); err != nil {
		return nil, err
	}
	return d, nil
}

func (d *Dir) cleanTemp() error {
	return filepath.WalkDir(d.path, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !e.IsDir() && strings.HasPrefix(e.Name(), tempPrefix) {
			if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("state: remove stale %s: %w", p, err)
			}
		}
		return nil
	})
}

// Path returns the absolute location of a file or directory inside the state
// directory, built from parts joined with the OS separator.
func (d *Dir) Path(parts ...string) string {
	return filepath.Join(append([]string{d.path}, parts...)...)
}

// ReadJSON decodes the named file into v. It reports false, with no error,
// when the file does not exist.
func (d *Dir) ReadJSON(name string, v any) (bool, error) {
	if !filepath.IsLocal(name) {
		return false, fmt.Errorf("state: name %q is outside the state directory", name)
	}
	b, err := os.ReadFile(d.Path(name))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("state: read %s: %w", name, err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return false, fmt.Errorf("state: decode %s: %w", name, err)
	}
	return true, nil
}

// WriteJSON atomically replaces the named file with the JSON encoding of v.
func (d *Dir) WriteJSON(name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("state: encode %s: %w", name, err)
	}
	return d.WriteFile(name, append(b, '\n'))
}

// WriteFile atomically replaces the named file with data, mode 0600.
func (d *Dir) WriteFile(name string, data []byte) error {
	if !filepath.IsLocal(name) {
		return fmt.Errorf("state: name %q is outside the state directory", name)
	}
	final := d.Path(name)
	dir := filepath.Dir(final)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("state: create %s: %w", dir, err)
	}
	f, err := os.CreateTemp(dir, tempPrefix+filepath.Base(name)+"-*")
	if err != nil {
		return fmt.Errorf("state: write %s: %w", name, err)
	}
	tmp := f.Name()
	fail := func(err error) error {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("state: write %s: %w", name, err)
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("state: write %s: %w", name, err)
	}
	if afterWriteHook != nil {
		if err := afterWriteHook(); err != nil {
			return fmt.Errorf("state: write %s: %w", name, err)
		}
	}
	if err := os.Rename(tmp, final); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("state: write %s: %w", name, err)
	}
	return syncDir(dir)
}

// syncDir flushes the directory entry so the rename survives a power cut.
// Windows cannot open a directory for this, so it is skipped there.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("state: sync %s: %w", dir, err)
	}
	defer f.Close()
	if err := f.Sync(); err != nil {
		return fmt.Errorf("state: sync %s: %w", dir, err)
	}
	return nil
}
