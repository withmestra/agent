// SPDX-License-Identifier: Apache-2.0

package fetch

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func payload() []byte { return bytes.Repeat([]byte("0123456789abcdef"), 4096) } // 64 KiB

// flaky serves body honouring Range; the first request is cut after cut bytes.
type flaky struct {
	body       []byte
	cut        int
	ignoreRang bool
	mu         sync.Mutex
	ranges     []string
}

func (s *flaky) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.ranges = append(s.ranges, r.Header.Get("Range"))
	first := len(s.ranges) == 1
	s.mu.Unlock()
	if s.ignoreRang {
		r.Header.Del("Range")
	}
	if first {
		w.Header().Set("Content-Length", "65536")
		w.WriteHeader(200)
		w.Write(s.body[:s.cut])
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler) // drop the connection mid-body
	}
	http.ServeContent(w, r, "f", time.Time{}, bytes.NewReader(s.body))
}

func TestResumeAfterCutVerifiesWholeFile(t *testing.T) {
	t.Parallel()
	body := payload()
	h := &flaky{body: body, cut: 20000}
	srv := httptest.NewServer(h)
	defer srv.Close()
	dst := filepath.Join(t.TempDir(), "out.bin")

	if err := ToFile(t.Context(), srv.Client(), srv.URL, dst, sum(body), 1<<20); err == nil {
		t.Fatal("cut download reported success")
	}
	if _, err := os.Stat(dst); err == nil {
		t.Fatal("final file exists after a cut download")
	}
	st, err := os.Stat(dst + PartSuffix)
	if err != nil || st.Size() != 20000 {
		t.Fatalf("partial file: %v %v", st, err)
	}
	if err := ToFile(t.Context(), srv.Client(), srv.URL, dst, sum(body), 1<<20); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dst)
	if !bytes.Equal(got, body) {
		t.Fatal("content differs after resume")
	}
	if h.ranges[1] != "bytes=20000-" {
		t.Fatalf("second request Range = %q", h.ranges[1])
	}
	if _, err := os.Stat(dst + PartSuffix); err == nil {
		t.Fatal("partial file left behind")
	}
}

func TestServerIgnoringRangeRestarts(t *testing.T) {
	t.Parallel()
	body := payload()
	srv := httptest.NewServer(&flaky{body: body, cut: 1000, ignoreRang: true})
	defer srv.Close()
	dst := filepath.Join(t.TempDir(), "out.bin")
	ToFile(t.Context(), srv.Client(), srv.URL, dst, "", 0)
	if err := ToFile(t.Context(), srv.Client(), srv.URL, dst, sum(body), 0); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dst)
	if !bytes.Equal(got, body) {
		t.Fatal("content differs")
	}
}

func TestStalePartialFileRestarts(t *testing.T) {
	t.Parallel()
	body := payload()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "f", time.Time{}, bytes.NewReader(body))
	}))
	defer srv.Close()
	dst := filepath.Join(t.TempDir(), "out.bin")
	// A partial file longer than the server's file: 416, then a clean restart.
	os.WriteFile(dst+PartSuffix, bytes.Repeat([]byte("x"), len(body)+10), 0o600)
	if err := ToFile(t.Context(), srv.Client(), srv.URL, dst, sum(body), 0); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dst)
	if !bytes.Equal(got, body) {
		t.Fatal("content differs")
	}
}

func TestWrongHashLeavesNothing(t *testing.T) {
	t.Parallel()
	body := payload()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
	defer srv.Close()
	dst := filepath.Join(t.TempDir(), "out.bin")
	err := ToFile(t.Context(), srv.Client(), srv.URL, dst, strings.Repeat("0", 64), 0)
	if err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("want hash error, got %v", err)
	}
	for _, p := range []string{dst, dst + PartSuffix} {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("%s exists after a bad hash", p)
		}
	}
}

func TestMaxSizeRefusesAndDeletes(t *testing.T) {
	t.Parallel()
	body := payload()
	chunked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(body[:30000])
		w.(http.Flusher).Flush()
		w.Write(body[30000:])
	}))
	defer chunked.Close()
	sized := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
	defer sized.Close()
	for _, srv := range []*httptest.Server{chunked, sized} {
		dst := filepath.Join(t.TempDir(), "out.bin")
		if err := ToFile(t.Context(), srv.Client(), srv.URL, dst, "", 1000); err == nil {
			t.Fatal("oversize body accepted")
		}
		for _, p := range []string{dst, dst + PartSuffix} {
			if _, err := os.Stat(p); err == nil {
				t.Fatalf("%s left behind", p)
			}
		}
	}
}

func TestDownloadReturnsHashAndSize(t *testing.T) {
	t.Parallel()
	body := payload()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
	defer srv.Close()
	dst := filepath.Join(t.TempDir(), "sub", "out.bin")
	s, n, err := Download(t.Context(), srv.Client(), srv.URL, dst, "", 0)
	if err != nil || s != sum(body) || n != int64(len(body)) {
		t.Fatalf("got %q %d %v", s, n, err)
	}
}

func TestHTTPErrorKeepsNothing(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	dst := filepath.Join(t.TempDir(), "out.bin")
	if err := ToFile(t.Context(), srv.Client(), srv.URL, dst, "", 0); err == nil {
		t.Fatal("404 accepted")
	}
	if _, err := os.Stat(dst + PartSuffix); err == nil {
		t.Fatal("partial file created for a 404")
	}
}
