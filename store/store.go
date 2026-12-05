// SPDX-License-Identifier: Apache-2.0

// Package store is the small key-value store the hosted app uses to keep its own settings on the device. Each key
// is one file under the state directory's store folder, written atomically.
package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"

	"withmestra.com/agent/state"
)

// Limits.
const (
	MaxKeyLen   = 128
	MaxValue    = 64 << 10
	MaxTotal    = 5 << 20
	valueSuffix = ".val"
)

var (
	ErrBadKey   = errors.New("store: key must be 1 to 128 characters of A-Z a-z 0-9 . _ -")
	ErrTooLarge = errors.New("store: value is larger than 64 KiB")
	ErrFull     = errors.New("store: the store would hold more than 5 MiB")
)

var keyRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// tempFile matches what state.WriteFile leaves after an interrupted write.
var tempFile = regexp.MustCompile(`^\.tmp-.+-[0-9]+$`)

// ValidKey reports whether key may be used. "." and ".." are refused; they match the character set but name
// directories.
func ValidKey(key string) bool {
	return keyRE.MatchString(key) && key != "." && key != ".."
}

// Store keeps values by key. It is safe for concurrent use.
type Store struct {
	state *state.Dir
	mu    sync.Mutex
}

// New opens the store and removes temporary files an interrupted write left behind.
func New(d *state.Dir) (*Store, error) {
	s := &Store{state: d}
	dir := d.Path("store")
	es, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	for _, e := range es {
		if !e.IsDir() && tempFile.MatchString(e.Name()) {
			os.Remove(d.Path("store", e.Name()))
		}
	}
	return s, nil
}

func (s *Store) file(key string) string { return "store/" + key + valueSuffix }

// Get returns the value for key; ok is false when there is none.
func (s *Store) Get(key string) (value []byte, ok bool, err error) {
	if !ValidKey(key) {
		return nil, false, ErrBadKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := os.ReadFile(s.state.Path(s.file(key)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("store: %w", err)
	}
	return b, true, nil
}

// Put stores value under key, replacing any earlier value.
func (s *Store) Put(key string, value []byte) error {
	if !ValidKey(key) {
		return ErrBadKey
	}
	if len(value) > MaxValue {
		return ErrTooLarge
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	total, own, err := s.sizes(key)
	if err != nil {
		return err
	}
	if total-own+int64(len(value)) > MaxTotal {
		return ErrFull
	}
	return s.state.WriteFile(s.file(key), value)
}

// Delete removes key. Deleting a missing key is not an error.
func (s *Store) Delete(key string) error {
	if !ValidKey(key) {
		return ErrBadKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err := os.Remove(s.state.Path(s.file(key)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	// Flush the removal so a power cut cannot bring the value back. Windows cannot open a directory to sync it.
	if runtime.GOOS != "windows" {
		dir, err := os.Open(s.state.Path("store"))
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		defer dir.Close()
		if err := dir.Sync(); err != nil {
			return fmt.Errorf("store: %w", err)
		}
	}
	return nil
}

// Wipe deletes every value, for a device that is reset or removed: nothing the previous operator's app stored
// is kept.
func (s *Store) Wipe() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.RemoveAll(s.state.Path("store")); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// sizes returns the total size of all values and the size of key's current value.
func (s *Store) sizes(key string) (total, own int64, err error) {
	es, err := os.ReadDir(s.state.Path("store"))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, fmt.Errorf("store: %w", err)
	}
	for _, e := range es {
		if !strings.HasSuffix(e.Name(), valueSuffix) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		total += info.Size()
		if e.Name() == key+valueSuffix {
			own = info.Size()
		}
	}
	return total, own, nil
}
