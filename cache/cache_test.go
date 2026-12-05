// SPDX-License-Identifier: Apache-2.0

package cache

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"withmestra.com/agent/state"
)

// media serves /<name> with 1000 bytes of that name's first letter.
func media(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := bytes.Repeat([]byte(r.URL.Path[1:2]), 1000)
		if strings.HasPrefix(r.URL.Path, "/mid") {
			body = bytes.Repeat([]byte("m"), 2500)
		}
		if strings.HasPrefix(r.URL.Path, "/big") {
			body = bytes.Repeat([]byte("b"), 5000)
		}
		http.ServeContent(w, r, "m", time.Time{}, bytes.NewReader(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func open(t *testing.T, srv *httptest.Server, max int64) (*Cache, *state.Dir) {
	t.Helper()
	d, err := state.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(d, srv.Client(), max)
	if err != nil {
		t.Fatal(err)
	}
	return c, d
}

func TestAddRecordsHashAndID(t *testing.T) {
	t.Parallel()
	srv := media(t)
	c, _ := open(t, srv, 10000)
	url := srv.URL + "/a.mp4"
	e, err := c.Add(t.Context(), url)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte(url))
	if e.ID != hex.EncodeToString(h[:])[:24] || len(e.ID) != 24 {
		t.Fatalf("ID = %q", e.ID)
	}
	body := bytes.Repeat([]byte("a"), 1000)
	bh := sha256.Sum256(body)
	if e.URL != url || e.Size != 1000 || e.SHA256 != hex.EncodeToString(bh[:]) {
		t.Fatalf("entry = %+v", e)
	}
	if got, _ := os.ReadFile(c.Path(e.ID)); !bytes.Equal(got, body) || c.Path(e.ID) != e.LocalPath {
		t.Fatal("file content or path wrong")
	}
	if c.Path("nope") != "" {
		t.Fatal("Path of unknown id not empty")
	}
	// Adding again is a hit: same entry, no second file.
	e2, err := c.Add(t.Context(), url)
	if err != nil || e2 != e || len(c.List()) != 1 {
		t.Fatalf("second add: %+v %v", e2, err)
	}
}

func TestEvictsLeastRecentlyUsedFirst(t *testing.T) {
	t.Parallel()
	srv := media(t)
	c, _ := open(t, srv, 3000) // room for three 1000-byte files
	var ids []string
	for _, n := range []string{"a", "b", "c"} {
		e, err := c.Add(t.Context(), srv.URL+"/"+n)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, e.ID)
	}
	c.Path(ids[0]) // a is now the most recent; b is the oldest
	d, err := c.Add(t.Context(), srv.URL+"/d")
	if err != nil {
		t.Fatal(err)
	}
	if c.Path(ids[1]) != "" {
		t.Fatal("b should have been evicted")
	}
	if _, err := os.Stat(filepath.Join(c.dir, ids[1]+".bin")); err == nil {
		t.Fatal("evicted file still on disk")
	}
	for _, id := range []string{ids[0], ids[2], d.ID} {
		if c.Path(id) == "" {
			t.Fatalf("%s evicted too early", id)
		}
	}
}

func TestLargerFileEvictsSeveralOldestFirst(t *testing.T) {
	t.Parallel()
	srv := media(t)
	c, _ := open(t, srv, 4000)
	var ids []string
	for _, n := range []string{"a", "b", "c"} {
		e, err := c.Add(t.Context(), srv.URL+"/"+n)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, e.ID)
	}
	c.Path(ids[0])
	mid, err := c.Add(t.Context(), srv.URL+"/mid") // 2500 bytes: needs b and c gone
	if err != nil {
		t.Fatal(err)
	}
	if c.Path(ids[1]) != "" || c.Path(ids[2]) != "" || c.Path(ids[0]) == "" || c.Path(mid.ID) == "" {
		t.Fatalf("wrong survivors: %+v", c.List())
	}
	if n := len(c.List()); n != 2 {
		t.Fatalf("%d entries", n)
	}
}

func TestFileLargerThanCacheRefusedAndNothingEvicted(t *testing.T) {
	t.Parallel()
	srv := media(t)
	c, _ := open(t, srv, 3000)
	a, _ := c.Add(t.Context(), srv.URL+"/a")
	if _, err := c.Add(t.Context(), srv.URL+"/big"); err == nil {
		t.Fatal("oversize file accepted")
	}
	if c.Path(a.ID) == "" {
		t.Fatal("existing entry evicted by a refused add")
	}
	des, _ := os.ReadDir(c.dir)
	for _, de := range des {
		if strings.HasPrefix(de.Name(), ID(srv.URL+"/big")) {
			t.Fatalf("%s left behind", de.Name())
		}
	}
}

func TestDelete(t *testing.T) {
	t.Parallel()
	srv := media(t)
	c, _ := open(t, srv, 10000)
	e, _ := c.Add(t.Context(), srv.URL+"/a")
	if err := c.Delete(e.ID); err != nil {
		t.Fatal(err)
	}
	if len(c.List()) != 0 || c.Path(e.ID) != "" {
		t.Fatal("entry still listed")
	}
	if _, err := os.Stat(e.LocalPath); err == nil {
		t.Fatal("file still on disk")
	}
	if err := c.Delete(e.ID); err != nil {
		t.Fatalf("deleting twice: %v", err)
	}
}

func TestSurvivesRestartWithUseOrder(t *testing.T) {
	t.Parallel()
	srv := media(t)
	c, d := open(t, srv, 3000)
	var ids []string
	for _, n := range []string{"a", "b", "c"} {
		e, _ := c.Add(t.Context(), srv.URL+"/"+n)
		ids = append(ids, e.ID)
	}
	c.Path(ids[0])
	c.Delete(ids[2]) // persists the index, including a's newer use
	e, _ := c.Add(t.Context(), srv.URL+"/c")
	before := c.List()

	c2, err := New(d, srv.Client(), 3000)
	if err != nil {
		t.Fatal(err)
	}
	after := c2.List()
	if len(after) != 3 {
		t.Fatalf("after restart %d entries", len(after))
	}
	for i := range after {
		if after[i] != before[i] {
			t.Fatalf("entry %d differs: %+v vs %+v", i, after[i], before[i])
		}
	}
	// Use order survived: b is the oldest (a was touched, c re-added), so it goes first.
	if _, err := c2.Add(t.Context(), srv.URL+"/d"); err != nil {
		t.Fatal(err)
	}
	if c2.Path(ids[1]) != "" || c2.Path(ids[0]) == "" || c2.Path(e.ID) == "" {
		t.Fatal("eviction order not preserved across restart")
	}
}

func TestStartupRemovesUnlistedAndTruncatedFiles(t *testing.T) {
	t.Parallel()
	srv := media(t)
	c, d := open(t, srv, 10000)
	e, _ := c.Add(t.Context(), srv.URL+"/a")
	orphan := filepath.Join(c.dir, strings.Repeat("0", 24)+".bin")
	os.WriteFile(orphan, []byte("x"), 0o600)
	part := filepath.Join(c.dir, strings.Repeat("1", 24)+".bin.part")
	os.WriteFile(part, []byte("x"), 0o600)
	os.Truncate(e.LocalPath, 10) // damaged file: size no longer matches the index

	c2, err := New(d, srv.Client(), 10000)
	if err != nil {
		t.Fatal(err)
	}
	if len(c2.List()) != 0 {
		t.Fatalf("damaged entry listed: %+v", c2.List())
	}
	for _, p := range []string{orphan, e.LocalPath} {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("%s not removed", p)
		}
	}
	if _, err := os.Stat(part); err == nil {
		t.Fatal("abandoned partial download not removed")
	}
}

func TestDefaultCapCountsCachedFiles(t *testing.T) {
	t.Parallel()
	srv := media(t)
	c, d := open(t, srv, 100000)
	c.Add(t.Context(), srv.URL+"/a") // 1000 bytes cached
	c2, err := newCache(d, srv.Client(), 0, func(string) (int64, error) { return 9000, nil })
	if err != nil {
		t.Fatal(err)
	}
	if c2.max != 5000 { // (9000 free + 1000 cached) / 2
		t.Fatalf("cap = %d, want 5000", c2.max)
	}
	if _, err := newCache(d, srv.Client(), 0, func(string) (int64, error) { return 0, errors.New("no statfs") }); err == nil {
		t.Fatal("unknown free space accepted without an explicit cap")
	}
	if c3, err := newCache(d, srv.Client(), 777, func(string) (int64, error) { return 0, errors.New("unused") }); err != nil || c3.max != 777 {
		t.Fatalf("explicit cap: %v", err)
	}
}

func TestDownloadFailureAddsNothing(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	c, _ := open(t, srv, 10000)
	if _, err := c.Add(t.Context(), srv.URL+"/gone"); err == nil {
		t.Fatal("404 accepted")
	}
	if len(c.List()) != 0 {
		t.Fatal("entry listed")
	}
}

func TestConcurrentAddsShareDownloads(t *testing.T) {
	t.Parallel()
	var hits sync.Map // path -> *atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, _ := hits.LoadOrStore(r.URL.Path, new(atomic.Int32))
		v.(*atomic.Int32).Add(1)
		http.ServeContent(w, r, "m", time.Time{}, bytes.NewReader(bytes.Repeat([]byte(r.URL.Path[1:2]), 1000)))
	}))
	defer srv.Close()
	c, _ := open(t, srv, 100000)
	urls := []string{"/a", "/b", "/c"}
	const per = 8
	results := make([][]Entry, len(urls))
	for i := range results {
		results[i] = make([]Entry, per)
	}
	var wg sync.WaitGroup
	for i, u := range urls {
		for j := 0; j < per; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				e, err := c.Add(t.Context(), srv.URL+u)
				if err != nil {
					t.Error(err)
				}
				results[i][j] = e
				c.List()
				c.Path(e.ID)
			}()
		}
	}
	wg.Wait()
	for i, u := range urls {
		for j := 1; j < per; j++ {
			if results[i][j] != results[i][0] {
				t.Fatalf("%s: callers got different entries", u)
			}
		}
		if results[i][0].ID == "" {
			t.Fatalf("%s: empty entry", u)
		}
	}
	if n := len(c.List()); n != len(urls) {
		t.Fatalf("%d entries", n)
	}
	// Single-flight is best effort across a finished download (later calls are hits), but
	// no URL can be fetched more than once because it is listed before inflight is cleared.
	for _, u := range urls {
		v, _ := hits.Load(u)
		if n := v.(*atomic.Int32).Load(); n != 1 {
			t.Fatalf("%s downloaded %d times", u, n)
		}
	}
}

func TestConcurrentAddsWithEvictionAndDelete(t *testing.T) {
	t.Parallel()
	srv := media(t)
	c, _ := open(t, srv, 3000)
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := string(rune('a' + i%6))
			e, err := c.Add(t.Context(), srv.URL+"/"+name)
			if err != nil {
				t.Error(err)
				return
			}
			c.Path(e.ID)
			if i%4 == 0 {
				c.Delete(e.ID)
			}
			c.List()
		}()
	}
	wg.Wait()
	var total int64
	for _, e := range c.List() {
		total += e.Size
		if _, err := os.Stat(e.LocalPath); err != nil {
			t.Fatalf("listed file missing: %v", err)
		}
	}
	if total > 3000 {
		t.Fatalf("cache holds %d bytes over its cap", total)
	}
}

func TestWipeForgetsEverything(t *testing.T) {
	t.Parallel()
	srv := media(t)
	c, d := open(t, srv, 10000)
	e, err := c.Add(t.Context(), srv.URL+"/a.mp4")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(d.Path("cache"), "x.bin.part"), []byte("partial"), 0o600)
	if err := c.Wipe(); err != nil {
		t.Fatal(err)
	}
	if len(c.List()) != 0 || c.Path(e.ID) != "" {
		t.Fatal("entries survived the wipe")
	}
	if es, _ := os.ReadDir(d.Path("cache")); len(es) != 0 {
		t.Fatalf("files survived the wipe: %v", es)
	}
	// A reopened cache is empty, and the cache still works.
	c2, err := New(d, srv.Client(), 10000)
	if err != nil || len(c2.List()) != 0 {
		t.Fatalf("reopened: %v %v", c2.List(), err)
	}
	if _, err := c.Add(t.Context(), srv.URL+"/b.mp4"); err != nil {
		t.Fatal(err)
	}
}
