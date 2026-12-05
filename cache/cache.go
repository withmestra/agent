// SPDX-License-Identifier: Apache-2.0

// Package cache keeps downloaded media on disk so the hosted app can play
// without a network.
//
// Each file is stored as cache/<id>.bin, where id is the first 24 hex digits
// of the SHA-256 of its URL, and listed in cache/index.json. The total size is
// capped; when a new file does not fit, the least recently used files are
// deleted first.
package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"withmestra.com/agent/internal/diskfree"
	"withmestra.com/agent/internal/fetch"
	"withmestra.com/agent/state"
)

const indexFile = "cache/index.json"

// Entry describes one cached file.
type Entry struct {
	ID        string `json:"id"`
	URL       string `json:"url"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	LocalPath string `json:"-"`
}

// stored is an Entry plus its place in the use order.
type stored struct {
	Entry
	Used uint64 `json:"used"`
}

type index struct {
	Clock   uint64   `json:"clock"`
	Entries []stored `json:"entries"`
}

// Cache is the media cache. It is safe for concurrent use.
type Cache struct {
	state  *state.Dir
	client *http.Client
	dir    string
	max    int64

	mu       sync.Mutex
	gen      uint64 // counts wipes; a download that started before one is dropped
	clock    uint64 // use counter: higher is more recent; no wall clock involved
	entries  map[string]*stored
	inflight map[string]*call
}

// ID returns the cache id for a URL.
func ID(url string) string {
	h := sha256.Sum256([]byte(url))
	return hex.EncodeToString(h[:])[:24]
}

// New opens the cache with a total size cap of maxBytes. A zero or negative
// maxBytes means half of what the cache could use now: the free disk space
// plus the files it already holds. Files that are not in the index and
// abandoned partial downloads are deleted.
func New(d *state.Dir, client *http.Client, maxBytes int64) (*Cache, error) {
	return newCache(d, client, maxBytes, diskfree.Avail)
}

// newCache is New with the free-space lookup supplied, for tests.
func newCache(d *state.Dir, client *http.Client, maxBytes int64, avail func(dir string) (int64, error)) (*Cache, error) {
	dir := d.Path("cache")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("cache: %w", err)
	}
	c := &Cache{state: d, client: client, dir: dir, entries: map[string]*stored{}, inflight: map[string]*call{}}
	var idx index
	if _, err := d.ReadJSON(indexFile, &idx); err != nil {
		// A damaged index is the same as an empty cache; the files are re-downloaded on demand.
		idx = index{}
	}
	c.clock = idx.Clock
	for i := range idx.Entries {
		e := idx.Entries[i]
		e.LocalPath = c.file(e.ID)
		if st, err := os.Stat(e.LocalPath); err != nil || st.Size() != e.Size {
			continue
		}
		c.entries[e.ID] = &e
	}
	if des, err := os.ReadDir(dir); err == nil {
		for _, de := range des {
			id, isBin := strings.CutSuffix(de.Name(), ".bin")
			if (isBin && c.entries[id] == nil) || strings.Contains(de.Name(), ".bin.part") {
				os.Remove(filepath.Join(dir, de.Name()))
			}
		}
	}
	if maxBytes <= 0 {
		free, err := avail(dir)
		if err != nil {
			return nil, fmt.Errorf("cache: %w (set the cache size explicitly)", err)
		}
		maxBytes = (free + c.total()) / 2
	}
	c.max = maxBytes
	return c, nil
}

func (c *Cache) file(id string) string { return filepath.Join(c.dir, id+".bin") }

// save writes the index atomically. The caller holds c.mu.
func (c *Cache) save() error {
	idx := index{Clock: c.clock}
	for _, e := range c.sorted() {
		idx.Entries = append(idx.Entries, *e)
	}
	return c.state.WriteJSON(indexFile, idx)
}

func (c *Cache) sorted() []*stored {
	out := make([]*stored, 0, len(c.entries))
	for _, e := range c.entries {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b *stored) int { return strings.Compare(a.ID, b.ID) })
	return out
}

func (c *Cache) total() int64 {
	var n int64
	for _, e := range c.entries {
		n += e.Size
	}
	return n
}

func (c *Cache) touch(e *stored) {
	c.clock++
	e.Used = c.clock
}

// call is one download in flight; waiters block on done.
type call struct {
	done  chan struct{}
	entry Entry
	err   error
}

// Add downloads url into the cache unless it is already there, and returns
// its entry. The hash is computed from the downloaded bytes. If the file
// would not fit, least recently used files are deleted to make room; a file
// larger than the whole cache is refused.
//
// Concurrent calls for the same URL share one download and get the same
// result; different URLs download in parallel. A file is listed (and so can
// be evicted) only once it is complete, so a download in progress is never
// evicted.
func (c *Cache) Add(ctx context.Context, url string) (Entry, error) {
	id := ID(url)
	for {
		c.mu.Lock()
		if e := c.entries[id]; e != nil {
			c.touch(e)
			c.mu.Unlock()
			return e.Entry, nil
		}
		if cl := c.inflight[id]; cl != nil {
			c.mu.Unlock()
			select {
			case <-cl.done:
			case <-ctx.Done():
				return Entry{}, ctx.Err()
			}
			// The other caller's cancellation is not ours: try again.
			if cl.err != nil && ctx.Err() == nil &&
				(errors.Is(cl.err, context.Canceled) || errors.Is(cl.err, context.DeadlineExceeded)) {
				continue
			}
			return cl.entry, cl.err
		}
		cl := &call{done: make(chan struct{})}
		c.inflight[id] = cl
		c.mu.Unlock()

		cl.entry, cl.err = c.download(ctx, id, url)
		c.mu.Lock()
		delete(c.inflight, id)
		c.mu.Unlock()
		close(cl.done)
		return cl.entry, cl.err
	}
}

func (c *Cache) download(ctx context.Context, id, url string) (Entry, error) {
	c.mu.Lock()
	gen := c.gen
	c.mu.Unlock()
	// The download runs unlocked so one slow file does not block other callers.
	sha, size, err := fetch.Download(ctx, c.client, url, c.file(id), "", c.max)
	if err != nil {
		return Entry{}, fmt.Errorf("cache: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != gen {
		os.Remove(c.file(id))
		return Entry{}, errors.New("cache: the cache was wiped during the download")
	}
	e := &stored{Entry: Entry{ID: id, URL: url, Size: size, SHA256: sha, LocalPath: c.file(id)}}
	c.touch(e)
	if err := c.makeRoom(size); err != nil {
		os.Remove(e.LocalPath)
		return Entry{}, err
	}
	c.entries[id] = e
	if err := c.save(); err != nil {
		delete(c.entries, id)
		os.Remove(e.LocalPath)
		return Entry{}, fmt.Errorf("cache: %w", err)
	}
	return e.Entry, nil
}

// makeRoom deletes least recently used entries until size more bytes fit.
func (c *Cache) makeRoom(size int64) error {
	if size > c.max {
		return fmt.Errorf("cache: file of %d bytes is larger than the %d byte cache", size, c.max)
	}
	for c.total()+size > c.max {
		var oldest *stored
		for _, e := range c.entries {
			if oldest == nil || e.Used < oldest.Used {
				oldest = e
			}
		}
		if oldest == nil {
			break
		}
		os.Remove(oldest.LocalPath)
		delete(c.entries, oldest.ID)
	}
	return nil
}

// List returns the cached files ordered by id.
func (c *Cache) List() []Entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []Entry{}
	for _, e := range c.sorted() {
		out = append(out, e.Entry)
	}
	return out
}

// Delete removes one file from the cache. Deleting an unknown id is not an error.
func (c *Cache) Delete(id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[id]
	if e == nil {
		return nil
	}
	delete(c.entries, id)
	// The index goes first: a crash then leaves an unlisted file, which New removes.
	if err := c.save(); err != nil {
		c.entries[id] = e
		return fmt.Errorf("cache: %w", err)
	}
	if err := os.Remove(e.LocalPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cache: %w", err)
	}
	return nil
}

// Wipe deletes every cached file, partial download and the index, for a device that is reset or removed:
// nothing of the previous operator's media is kept. A download in progress is dropped when it finishes.
func (c *Cache) Wipe() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	c.entries = map[string]*stored{}
	c.clock = 0
	es, err := os.ReadDir(c.dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cache: %w", err)
	}
	var errs []error
	for _, e := range es {
		if err := os.RemoveAll(filepath.Join(c.dir, e.Name())); err != nil {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("cache: %w", err)
	}
	return nil
}

// Path returns where the file for id is stored, or "" when it is not cached.
// It counts as a use of the file for eviction. The use order is written to
// disk with the next change to the cache, not on every call.
func (c *Cache) Path(id string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[id]
	if e == nil {
		return ""
	}
	c.touch(e)
	return e.LocalPath
}
