// SPDX-License-Identifier: Apache-2.0

package appbundle

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"withmestra.com/agent/protocol"
	"withmestra.com/agent/state"
)

type entry struct {
	name string
	body string
	mode fs.FileMode // 0 = regular
}

func makeZip(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.mode != 0 {
			h.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(e.body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func goodZip(t *testing.T, marker string) []byte {
	return makeZip(t, entry{name: "index.html", body: "<html>" + marker + "</html>"}, entry{name: "js/app.js", body: "1"})
}

func appFor(url string, z []byte, version string) protocol.App {
	h := sha256.Sum256(z)
	return protocol.App{Kind: protocol.AppBundle, URL: url, SHA256: hex.EncodeToString(h[:]), Size: int64(len(z)), Version: version}
}

func serve(t *testing.T, z []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "b.zip", time.Time{}, bytes.NewReader(z))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newStore(t *testing.T, srv *httptest.Server) (*Store, *state.Dir) {
	t.Helper()
	d, err := state.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	var c *http.Client
	if srv != nil {
		c = srv.Client()
	}
	s, err := NewStore(d, c)
	if err != nil {
		t.Fatal(err)
	}
	return s, d
}

// assertNothingLive checks that no bundle is current and no bundle directory exists.
func assertNothingLive(t *testing.T, s *Store) {
	t.Helper()
	if dir, _ := s.Current(); dir != "" {
		t.Fatalf("Current() = %q, want none", dir)
	}
	es, _ := os.ReadDir(s.root)
	for _, e := range es {
		if shaDir.MatchString(e.Name()) {
			t.Fatalf("bundle dir %s exists", e.Name())
		}
	}
}

func TestInstallAndCurrent(t *testing.T) {
	t.Parallel()
	z := goodZip(t, "one")
	srv := serve(t, z)
	s, _ := newStore(t, srv)
	if dir, v := s.Current(); dir != "" || v != "" {
		t.Fatalf("empty store: %q %q", dir, v)
	}
	app := appFor(srv.URL, z, "1.0")
	dir, err := s.Install(t.Context(), app)
	if err != nil {
		t.Fatal(err)
	}
	if dir != filepath.Join(s.root, app.SHA256) {
		t.Fatalf("dir = %s", dir)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "js", "app.js"))
	if string(got) != "1" {
		t.Fatal("nested file missing")
	}
	if cd, v := s.Current(); cd != dir || v != "1.0" {
		t.Fatalf("Current = %q %q", cd, v)
	}
	// The download is gone; reinstalling the same bundle needs no network.
	if _, err := os.Stat(filepath.Join(s.root, app.SHA256+".zip")); err == nil {
		t.Fatal("zip left behind")
	}
	srv.Close()
	if _, err := s.Install(t.Context(), app); err != nil {
		t.Fatalf("reinstall of an installed bundle: %v", err)
	}
}

func TestInstallSurvivesRestart(t *testing.T) {
	t.Parallel()
	z := goodZip(t, "one")
	srv := serve(t, z)
	s, d := newStore(t, srv)
	dir, err := s.Install(t.Context(), appFor(srv.URL, z, "1.0"))
	if err != nil {
		t.Fatal(err)
	}
	s2, err := NewStore(d, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if cd, v := s2.Current(); cd != dir || v != "1.0" {
		t.Fatalf("after restart: %q %q", cd, v)
	}
}

func TestWrongHashNothingLive(t *testing.T) {
	t.Parallel()
	z := goodZip(t, "one")
	srv := serve(t, z)
	s, _ := newStore(t, srv)
	app := appFor(srv.URL, z, "1")
	app.SHA256 = strings.Repeat("a", 64)
	if _, err := s.Install(t.Context(), app); err == nil {
		t.Fatal("wrong hash accepted")
	}
	assertNothingLive(t, s)
}

func TestWrongSizeNothingLive(t *testing.T) {
	t.Parallel()
	z := goodZip(t, "one")
	srv := serve(t, z)
	s, _ := newStore(t, srv)
	app := appFor(srv.URL, z, "1")
	app.Size--
	if _, err := s.Install(t.Context(), app); err == nil {
		t.Fatal("wrong size accepted")
	}
	assertNothingLive(t, s)
}

func TestInterruptedDownloadResumes(t *testing.T) {
	t.Parallel()
	z := makeZip(t, entry{name: "index.html", body: strings.Repeat("x", 50000)})
	var reqs atomic.Int32
	var ranges atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reqs.Add(1) == 1 {
			w.Header().Set("Content-Length", strconv.Itoa(len(z)))
			w.WriteHeader(200)
			w.Write(z[:len(z)/2])
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
		ranges.Store(r.Header.Get("Range"))
		http.ServeContent(w, r, "b.zip", time.Time{}, bytes.NewReader(z))
	}))
	defer srv.Close()
	s, _ := newStore(t, srv)
	app := appFor(srv.URL, z, "1")

	// The first response promises the whole file and is cut halfway.
	if _, err := s.Install(t.Context(), app); err == nil {
		t.Fatal("cut download reported success")
	}
	assertNothingLive(t, s)
	if _, err := os.Stat(filepath.Join(s.root, app.SHA256+".zip.part")); err != nil {
		t.Fatalf("partial download not kept: %v", err)
	}
	// A restart keeps the partial file.
	s2, err := NewStore(s.state, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Install(t.Context(), app); err != nil {
		t.Fatal(err)
	}
	if r, _ := ranges.Load().(string); !strings.HasPrefix(r, "bytes=") {
		t.Fatalf("resume did not use Range: %q", r)
	}
	if dir, _ := s2.Current(); dir == "" {
		t.Fatal("not live after resume")
	}
}

func TestRefusedArchives(t *testing.T) {
	t.Parallel()
	idx := entry{name: "index.html", body: "ok"}
	cases := []struct {
		name    string
		entries []entry
		want    string
	}{
		{"parent segment", []entry{idx, {name: "../evil.txt", body: "x"}}, "unsafe"},
		{"nested parent", []entry{idx, {name: "a/../../evil.txt", body: "x"}}, "unsafe"},
		{"absolute", []entry{idx, {name: "/etc/evil", body: "x"}}, "unsafe"},
		{"backslash", []entry{idx, {name: `..\evil`, body: "x"}}, "unsafe"},
		{"symlink", []entry{idx, {name: "link", body: "/etc/passwd", mode: fs.ModeSymlink | 0o777}}, "not a regular"},
		{"device", []entry{idx, {name: "dev", mode: fs.ModeDevice | 0o600}}, "not a regular"},
		{"duplicate", []entry{idx, {name: "a.txt", body: "1"}, {name: "a.txt", body: "2"}}, "duplicate"},
		{"no index", []entry{{name: "other.html", body: "x"}}, "index.html"},
		{"index not at root", []entry{{name: "site/index.html", body: "x"}}, "index.html"},
		{"index is a directory", []entry{{name: "index.html/", mode: fs.ModeDir | 0o755}}, "index.html"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			z := makeZip(t, c.entries...)
			srv := serve(t, z)
			s, _ := newStore(t, srv)
			_, err := s.Install(t.Context(), appFor(srv.URL, z, "1"))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
			assertNothingLive(t, s)
			// Nothing was written outside the unpack directory.
			if _, err := os.Stat(filepath.Join(s.root, "evil.txt")); err == nil {
				t.Fatal("entry escaped")
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(s.root), "evil.txt")); err == nil {
				t.Fatal("entry escaped the apps directory")
			}
			es, _ := os.ReadDir(s.root)
			for _, e := range es {
				if strings.HasPrefix(e.Name(), unpackStem) {
					t.Fatalf("scratch dir %s left behind", e.Name())
				}
			}
		})
	}
}

func TestSizeAndCountCapsCountRealBytes(t *testing.T) {
	t.Parallel()
	// The caps are lowered on the store; the archive's headers are not trusted, only the bytes copied.
	big := makeZip(t, entry{name: "index.html", body: "ok"}, entry{name: "big.bin", body: strings.Repeat("z", 5000)})
	many := makeZip(t, entry{name: "index.html", body: "ok"}, entry{name: "a", body: "1"}, entry{name: "b", body: "2"}, entry{name: "c", body: "3"})
	for _, c := range []struct {
		name string
		z    []byte
		set  func(*Store)
	}{
		{"bytes", big, func(s *Store) { s.maxBytes = 4000 }},
		{"files", many, func(s *Store) { s.maxFiles = 3 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			srv := serve(t, c.z)
			s, _ := newStore(t, srv)
			c.set(s)
			if _, err := s.Install(t.Context(), appFor(srv.URL, c.z, "1")); err == nil {
				t.Fatal("over-limit bundle accepted")
			}
			assertNothingLive(t, s)
		})
	}
	// At the limit it is accepted.
	srv := serve(t, big)
	s, _ := newStore(t, srv)
	s.maxBytes = 5002
	if _, err := s.Install(t.Context(), appFor(srv.URL, big, "1")); err != nil {
		t.Fatalf("bundle exactly at the limit: %v", err)
	}
}

// Not parallel: sets the package-level hook.
func TestCrashAtEveryStepKeepsACompleteVersion(t *testing.T) {
	oldZ, newZ := goodZip(t, "old"), goodZip(t, "new")
	srvOld, srvNew := serve(t, oldZ), serve(t, newZ)
	for _, at := range []string{"downloaded", "unpacked", "placed", "switched"} {
		t.Run(at, func(t *testing.T) {
			s, d := newStore(t, srvNew)
			oldApp := appFor(srvOld.URL, oldZ, "1")
			newApp := appFor(srvNew.URL, newZ, "2")
			s.client = srvOld.Client()
			oldDir, err := s.Install(t.Context(), oldApp)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.MarkGood(oldApp.SHA256); err != nil {
				t.Fatal(err)
			}

			crash := errors.New("power cut")
			hook = func(step string) error {
				if step == at {
					return crash
				}
				return nil
			}
			_, err = s.Install(t.Context(), newApp)
			hook = nil
			if !errors.Is(err, crash) {
				t.Fatalf("want crash, got %v", err)
			}
			assertComplete := func(wantNew bool) {
				t.Helper()
				dir, v := s.Current()
				wantDir, wantV := oldDir, "1"
				if wantNew {
					wantDir, wantV = filepath.Join(s.root, newApp.SHA256), "2"
				}
				if dir != wantDir || v != wantV {
					t.Fatalf("Current = %q %q, want %q %q", dir, v, wantDir, wantV)
				}
				if _, err := os.Stat(filepath.Join(dir, "index.html")); err != nil {
					t.Fatalf("current bundle incomplete: %v", err)
				}
			}
			assertComplete(at == "switched")

			// Restart: leftovers are cleaned and the same bundle is still current.
			s2, err := NewStore(d, srvNew.Client())
			if err != nil {
				t.Fatal(err)
			}
			s = s2
			assertComplete(at == "switched")
			es, _ := os.ReadDir(s.root)
			for _, e := range es {
				if strings.HasPrefix(e.Name(), unpackStem) || strings.HasSuffix(e.Name(), ".zip") {
					t.Fatalf("leftover %s after restart", e.Name())
				}
			}
			// Retrying the install finishes the job.
			if _, err := s.Install(t.Context(), newApp); err != nil {
				t.Fatal(err)
			}
			assertComplete(true)
		})
	}
}

func TestRollbackReturnsLastGoodAndPrunes(t *testing.T) {
	t.Parallel()
	zs := [][]byte{goodZip(t, "a"), goodZip(t, "b"), goodZip(t, "c")}
	srvs := []*httptest.Server{serve(t, zs[0]), serve(t, zs[1]), serve(t, zs[2])}
	s, _ := newStore(t, nil)
	install := func(i int, v string) protocol.App {
		s.client = srvs[i].Client()
		app := appFor(srvs[i].URL, zs[i], v)
		if _, err := s.Install(t.Context(), app); err != nil {
			t.Fatal(err)
		}
		return app
	}
	if ok, err := s.Rollback(); ok || err != nil {
		t.Fatalf("rollback with nothing: %v %v", ok, err)
	}
	a := install(0, "a")
	if err := s.MarkGood(a.SHA256); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.Rollback(); ok {
		t.Fatal("rollback to itself")
	}
	b := install(1, "b")
	c := install(2, "c") // b was never marked good, so it is pruned
	for _, app := range []protocol.App{a, c} {
		if _, err := os.Stat(filepath.Join(s.root, app.SHA256)); err != nil {
			t.Fatalf("kept bundle missing: %v", err)
		}
	}
	if _, err := os.Stat(filepath.Join(s.root, b.SHA256)); err == nil {
		t.Fatal("older bundle not pruned")
	}
	ok, err := s.Rollback()
	if err != nil || !ok {
		t.Fatalf("rollback: %v %v", ok, err)
	}
	if dir, v := s.Current(); dir != filepath.Join(s.root, a.SHA256) || v != "a" {
		t.Fatalf("after rollback: %q %q", dir, v)
	}
	if _, err := os.Stat(filepath.Join(s.root, c.SHA256)); err == nil {
		t.Fatal("rolled-back bundle not pruned")
	}
	if ok, _ := s.Rollback(); ok {
		t.Fatal("second rollback should have nothing to do")
	}
	if err := s.MarkGood(strings.Repeat("e", 64)); err == nil {
		t.Fatal("MarkGood of an unknown bundle accepted")
	}
}

func TestInstallRefusesNonBundleApp(t *testing.T) {
	t.Parallel()
	s, _ := newStore(t, nil)
	if _, err := s.Install(t.Context(), protocol.App{Kind: protocol.AppURL, URL: "https://x.example/"}); err == nil {
		t.Fatal("url app accepted")
	}
}

// readSignal is a response body that closes written when it is asked for more after handing out some bytes:
// the reader (fetch's copy loop) has then written those bytes to its file.
type readSignal struct {
	io.ReadCloser
	n       int
	written func()
}

func (r *readSignal) Read(p []byte) (int, error) {
	if r.n > 0 {
		r.written()
	}
	n, err := r.ReadCloser.Read(p)
	r.n += n
	return n, err
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCurrentAndMarkGoodDoNotWaitForADownload(t *testing.T) {
	t.Parallel()
	oldZ := goodZip(t, "old")
	newZ := makeZip(t, entry{name: "index.html", body: strings.Repeat("n", 20000)})
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/old" {
			http.ServeContent(w, r, "b.zip", time.Time{}, bytes.NewReader(oldZ))
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(newZ)))
		w.WriteHeader(200)
		w.Write(newZ[:len(newZ)/2])
		w.(http.Flusher).Flush()
		select { // the body stays open until the test lets it finish
		case <-release:
		case <-r.Context().Done():
			return
		}
		w.Write(newZ[len(newZ)/2:])
	}))
	t.Cleanup(srv.Close)
	// Registered after srv.Close, so it runs first: a failing check cannot leave the handler holding Close up.
	finish := sync.OnceFunc(func() { close(release) })
	t.Cleanup(finish)

	// The download counts as stuck once the agent has written the first half to its partial file and waits for
	// the rest. The server flushing that half is not enough: the agent may not have read it, or even created
	// the file, yet.
	written := make(chan struct{})
	base := srv.Client().Transport
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp, err := base.RoundTrip(r)
		if err == nil && r.URL.Path == "/new" {
			resp.Body = &readSignal{ReadCloser: resp.Body, written: sync.OnceFunc(func() { close(written) })}
		}
		return resp, err
	})}
	d, err := state.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewStore(d, client)
	if err != nil {
		t.Fatal(err)
	}
	oldApp := appFor(srv.URL+"/old", oldZ, "1")
	oldDir, err := s.Install(t.Context(), oldApp)
	if err != nil {
		t.Fatal(err)
	}
	newApp := appFor(srv.URL+"/new", newZ, "2")
	done := make(chan error, 1)
	go func() { _, err := s.Install(t.Context(), newApp); done <- err }()
	select {
	case <-written:
	case err := <-done:
		t.Fatalf("install ended before the download stalled: %v", err)
	}

	// Everything the local server and the agent call must answer while the download is stuck.
	if dir, v := s.Current(); dir != oldDir || v != "1" {
		t.Fatalf("Current during install = %q %q", dir, v)
	}
	if err := s.MarkGood(oldApp.SHA256); err != nil {
		t.Fatal(err)
	}
	// The unfinished download must survive that MarkGood's pruning.
	if st, err := os.Stat(filepath.Join(s.root, newApp.SHA256+".zip.part")); err != nil || st.Size() == 0 {
		t.Fatalf("in-flight download pruned: %v %v", st, err)
	}
	finish()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if dir, v := s.Current(); dir != filepath.Join(s.root, newApp.SHA256) || v != "2" {
		t.Fatalf("after install: %q %q", dir, v)
	}
	es, _ := os.ReadDir(s.root)
	for _, e := range es {
		if strings.HasPrefix(e.Name(), trashStem) {
			t.Fatalf("trash %s left behind", e.Name())
		}
	}
}

func TestOversizeBundleRefusedBeforeDownload(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	s, _ := newStore(t, srv)
	app := protocol.App{Kind: protocol.AppBundle, URL: srv.URL, SHA256: strings.Repeat("a", 64), Size: MaxBytes + zipOverhead + 1, Version: "1"}
	if _, err := s.Install(t.Context(), app); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("want size refusal, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("server was contacted")
	}
}

func TestNewStoreRemovesTrash(t *testing.T) {
	t.Parallel()
	s, d := newStore(t, nil)
	os.MkdirAll(filepath.Join(s.root, trashStem+"1-x", "sub"), 0o755)
	if _, err := NewStore(d, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.root, trashStem+"1-x")); err == nil {
		t.Fatal("trash not removed")
	}
}

func TestRolledBackIsRememberedUntilAnotherBundleIsInstalled(t *testing.T) {
	t.Parallel()
	za, zb, zc := goodZip(t, "a"), goodZip(t, "b"), goodZip(t, "c")
	sa, sb, sc := serve(t, za), serve(t, zb), serve(t, zc)
	s, d := newStore(t, sa)
	a := appFor(sa.URL, za, "a")
	if _, err := s.Install(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkGood(a.SHA256); err != nil {
		t.Fatal(err)
	}
	s.client = sb.Client()
	b := appFor(sb.URL, zb, "b")
	if _, err := s.Install(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	if s.RolledBack() != "" {
		t.Fatal("a record before any rollback")
	}
	if ok, err := s.Rollback(); !ok || err != nil {
		t.Fatalf("rollback: %v %v", ok, err)
	}
	if s.RolledBack() != b.SHA256 {
		t.Fatalf("rolled back = %q, want b", s.RolledBack())
	}
	// A restart: the record is on disk.
	s2, err := NewStore(d, sc.Client())
	if err != nil {
		t.Fatal(err)
	}
	if s2.RolledBack() != b.SHA256 {
		t.Fatalf("after reopening, rolled back = %q", s2.RolledBack())
	}
	// Installing a different bundle clears it.
	if _, err := s2.Install(t.Context(), appFor(sc.URL, zc, "c")); err != nil {
		t.Fatal(err)
	}
	if s2.RolledBack() != "" {
		t.Fatalf("record kept after a different bundle: %q", s2.RolledBack())
	}
	// ForgetRolledBack clears it too (the config moved to a URL app).
	if ok, _ := s2.Rollback(); !ok {
		t.Fatal("no rollback to a")
	}
	if err := s2.ForgetRolledBack(); err != nil || s2.RolledBack() != "" {
		t.Fatalf("ForgetRolledBack: %v %q", err, s2.RolledBack())
	}
}

func TestWipeRemovesEveryBundle(t *testing.T) {
	t.Parallel()
	z := goodZip(t, "a")
	srv := serve(t, z)
	s, _ := newStore(t, srv)
	if _, err := s.Install(t.Context(), appFor(srv.URL, z, "a")); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(s.root, "partial.zip.part"), []byte("x"), 0o600)
	if err := s.Wipe(); err != nil {
		t.Fatal(err)
	}
	if dir, _ := s.Current(); dir != "" {
		t.Fatalf("a bundle is still current: %s", dir)
	}
	es, err := os.ReadDir(s.root)
	if err != nil || len(es) != 0 {
		t.Fatalf("apps/ after a wipe: %v %v", es, err)
	}
	// The store still works.
	if _, err := s.Install(t.Context(), appFor(srv.URL, z, "a")); err != nil {
		t.Fatal(err)
	}
}
