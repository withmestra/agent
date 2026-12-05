// SPDX-License-Identifier: Apache-2.0

package localapi

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"withmestra.com/agent/appbundle"
	"withmestra.com/agent/cache"
	"withmestra.com/agent/device"
	"withmestra.com/agent/protocol"
	"withmestra.com/agent/state"
	"withmestra.com/agent/store"
	"withmestra.com/panels"
)

const appOrigin = "https://app.example.com"

type fakePanel struct {
	state panels.State
	err   error
	did   [][2]string
}

func (p *fakePanel) Status(context.Context) (panels.State, error) { return p.state, p.err }
func (p *fakePanel) Do(_ context.Context, c, v string) error {
	p.did = append(p.did, [2]string{c, v})
	return p.err
}

type env struct {
	srv    *Server
	base   string
	token  string
	dev    *device.Fake
	panel  *fakePanel
	cache  *cache.Cache
	bundle *appbundle.Store
	media  *httptest.Server
	state  *state.Dir
}

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		body := files[name]
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

var bundleFiles = map[string]string{
	"index.html":      "<html>hello</html>",
	"js/app.js":       "console.log(1)",
	"css/site.css":    "body{}",
	"img/logo.svg":    "<svg/>",
	"data/blob.bin":   "xx",
	"wasm/mod.wasm":   "\x00asm",
	"fonts/a.woff2":   "w",
	"sub/index.html":  "<html>sub</html>",
	"manifest.json":   "{}",
	"secret/.hidden":  "h",
	"media/clip.webm": "v",
}

// setup starts a server over fresh state. With bundle set, an app bundle is installed.
func setup(t *testing.T, bundle bool, origin string) *env {
	t.Helper()
	d, err := state.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	e := &env{state: d, dev: device.NewFake(), panel: &fakePanel{}}

	e.media = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := bytes.Repeat([]byte("0123456789"), 100)
		http.ServeContent(w, r, "m", time.Time{}, bytes.NewReader(body))
	}))
	t.Cleanup(e.media.Close)
	e.cache, err = cache.New(d, e.media.Client(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}

	z := zipOf(t, bundleFiles)
	zsrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "b.zip", time.Time{}, bytes.NewReader(z))
	}))
	t.Cleanup(zsrv.Close)
	e.bundle, err = appbundle.NewStore(d, zsrv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if bundle {
		sum := sha256.Sum256(z)
		app := protocol.App{Kind: protocol.AppBundle, URL: zsrv.URL + "/b.zip", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(z)), Version: "7"}
		if _, err := e.bundle.Install(t.Context(), app); err != nil {
			t.Fatal(err)
		}
	}
	st, err := store.New(d)
	if err != nil {
		t.Fatal(err)
	}
	e.srv = New(Options{
		Bundle: e.bundle, Cache: e.cache, Store: st, Ops: e.dev, Panel: e.panel, AppOrigin: origin,
		Now: func() time.Time { return time.Date(2031, 2, 3, 4, 5, 6, 789e6, time.UTC) },
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	e.base, err = e.srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	e.token = e.srv.Token()
	return e
}

// do sends a request with the token unless hdr overrides Authorization.
func (e *env) do(t *testing.T, method, path string, body io.Reader, hdr ...string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, e.base+path, body)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(path, "/api/") {
		req.Header.Set("Authorization", "Bearer "+e.token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		if hdr[i] == "Host" {
			req.Host = hdr[i+1]
			continue
		}
		if hdr[i+1] == "" {
			req.Header.Del(hdr[i])
		} else {
			req.Header.Set(hdr[i], hdr[i+1])
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func readAll(t *testing.T, r *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func wantStatus(t *testing.T, r *http.Response, code int) string {
	t.Helper()
	b := readAll(t, r)
	if r.StatusCode != code {
		t.Fatalf("%s %s: status %d, want %d; body %s", r.Request.Method, r.Request.URL.Path, r.StatusCode, code, b)
	}
	return b
}

// wantError checks the JSON error shape and code.
func wantError(t *testing.T, r *http.Response, status int, code string) {
	t.Helper()
	b := wantStatus(t, r, status)
	var eb struct{ Error, Message string }
	if err := json.Unmarshal([]byte(b), &eb); err != nil || eb.Error != code || eb.Message == "" {
		t.Fatalf("error body %q: want code %q with a message (%v)", b, code, err)
	}
	if ct := r.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("error Content-Type %q", ct)
	}
}

func jsonBody(s string) io.Reader { return strings.NewReader(s) }

func TestEveryEndpointNeedsTheToken(t *testing.T) {
	t.Parallel()
	e := setup(t, true, "")
	id := cache.ID("x")
	calls := []struct{ method, path string }{
		{"GET", "/api/v1/device"}, {"GET", "/api/v1/time"}, {"GET", "/api/v1/cache"}, {"POST", "/api/v1/cache"},
		{"DELETE", "/api/v1/cache/" + id}, {"GET", "/api/v1/cache/" + id + "/file"},
		{"POST", "/api/v1/screenshot"}, {"GET", "/api/v1/volume"}, {"PUT", "/api/v1/volume"},
		{"GET", "/api/v1/display/power"}, {"PUT", "/api/v1/display/power"}, {"GET", "/api/v1/panel"},
		{"POST", "/api/v1/panel"}, {"GET", "/api/v1/store/k"}, {"PUT", "/api/v1/store/k"}, {"DELETE", "/api/v1/store/k"},
		{"GET", "/api/v1/nothing"},
	}
	headers := map[string][]string{
		"no token":      {"Authorization", ""},
		"wrong token":   {"Authorization", "Bearer " + strings.Repeat("A", 43)},
		"empty bearer":  {"Authorization", "Bearer "},
		"other scheme":  {"Authorization", "Basic " + e.token},
		"bare token":    {"Authorization", e.token},
		"token in path": {"Authorization", ""},
	}
	for name, h := range headers {
		for _, c := range calls {
			path := c.path
			if name == "token in path" {
				path += "?token=" + e.token
			}
			r := e.do(t, c.method, path, jsonBody("{}"), h...)
			if r.StatusCode != 401 {
				t.Errorf("%s: %s %s = %d, want 401", name, c.method, c.path, r.StatusCode)
				continue
			}
			wantError(t, r, 401, "unauthorized")
			if r.Header.Get("WWW-Authenticate") == "" {
				t.Errorf("%s %s: no WWW-Authenticate", c.method, c.path)
			}
		}
	}
	if len(e.dev.Calls()) != 0 {
		t.Fatalf("a refused call reached the device: %v", e.dev.Calls())
	}
	// The scheme name is case-insensitive.
	r := e.do(t, "GET", "/api/v1/device", nil, "Authorization", "bearer "+e.token)
	wantStatus(t, r, 200)
}

func TestOtherOriginRefusedEvenWithToken(t *testing.T) {
	t.Parallel()
	e := setup(t, true, appOrigin)
	for _, origin := range []string{
		"https://evil.example", "http://app.example.com", "https://app.example.com:8443", "null",
		"https://app.example.com.evil.example", "http://127.0.0.1:1", "http://localhost",
	} {
		for _, p := range []string{"/api/v1/device", "/app/index.html", "/cache/" + cache.ID("x")} {
			r := e.do(t, "GET", p, nil, "Origin", origin)
			wantError(t, r, 403, "forbidden")
			if r.Header.Get("Access-Control-Allow-Origin") != "" {
				t.Errorf("origin %q was granted CORS", origin)
			}
		}
		r := e.do(t, "PUT", "/api/v1/volume", jsonBody(`{"volume":3}`), "Origin", origin)
		wantError(t, r, 403, "forbidden")
	}
	if got := e.dev.Calls(); len(got) != 0 {
		t.Fatalf("a refused call reached the device: %v", got)
	}
}

func TestSameOriginAndAppOriginAllowed(t *testing.T) {
	t.Parallel()
	e := setup(t, true, appOrigin+"/some/page?x=1")
	port := strings.TrimPrefix(e.base, "http://127.0.0.1:")

	for _, origin := range []string{e.base, "http://localhost:" + port} {
		r := e.do(t, "GET", "/api/v1/device", nil, "Origin", origin)
		wantStatus(t, r, 200)
		if r.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("same-origin %q got CORS headers", origin)
		}
	}
	r := e.do(t, "GET", "/api/v1/device", nil, "Origin", appOrigin)
	wantStatus(t, r, 200)
	if got := r.Header.Get("Access-Control-Allow-Origin"); got != appOrigin {
		t.Fatalf("Allow-Origin = %q", got)
	}
	if !strings.Contains(r.Header.Get("Vary"), "Origin") {
		t.Fatalf("Vary = %q", r.Header.Get("Vary"))
	}
	// Errors from an allowed origin carry the headers too, so the page can read them.
	r = e.do(t, "GET", "/api/v1/device", nil, "Origin", appOrigin, "Authorization", "")
	wantError(t, r, 401, "unauthorized")
	if r.Header.Get("Access-Control-Allow-Origin") != appOrigin {
		t.Fatal("401 lacks the CORS header")
	}
	// Still needs the token.
	r = e.do(t, "GET", "/api/v1/device", nil, "Origin", appOrigin, "Authorization", "Bearer nope")
	wantError(t, r, 401, "unauthorized")

	// The allowed origin can follow a config change.
	e.srv.SetAppOrigin("https://other.example:8443")
	wantError(t, e.do(t, "GET", "/api/v1/device", nil, "Origin", appOrigin), 403, "forbidden")
	wantStatus(t, e.do(t, "GET", "/api/v1/device", nil, "Origin", "https://other.example:8443"), 200)
	e.srv.SetAppOrigin("")
	wantError(t, e.do(t, "GET", "/api/v1/device", nil, "Origin", "https://other.example:8443"), 403, "forbidden")
}

func TestNoAppOriginMeansNoCrossOrigin(t *testing.T) {
	t.Parallel()
	e := setup(t, true, "")
	wantError(t, e.do(t, "GET", "/api/v1/device", nil, "Origin", appOrigin), 403, "forbidden")
	wantError(t, e.do(t, "GET", "/api/v1/device", nil, "Origin", ""+"https://"), 403, "forbidden")
}

func TestPreflight(t *testing.T) {
	t.Parallel()
	e := setup(t, false, appOrigin)
	// A preflight carries no token.
	r := e.do(t, "OPTIONS", "/api/v1/volume", nil, "Origin", appOrigin,
		"Access-Control-Request-Method", "PUT", "Access-Control-Request-Headers", "authorization, content-type",
		"Access-Control-Request-Private-Network", "true")
	wantStatus(t, r, 204)
	h := r.Header
	if h.Get("Access-Control-Allow-Origin") != appOrigin {
		t.Fatalf("Allow-Origin %q", h.Get("Access-Control-Allow-Origin"))
	}
	for _, m := range []string{"GET", "POST", "PUT", "DELETE"} {
		if !strings.Contains(h.Get("Access-Control-Allow-Methods"), m) {
			t.Errorf("Allow-Methods %q lacks %s", h.Get("Access-Control-Allow-Methods"), m)
		}
	}
	if got := h.Get("Access-Control-Allow-Headers"); !strings.Contains(got, "Authorization") || !strings.Contains(got, "Content-Type") {
		t.Fatalf("Allow-Headers %q", got)
	}
	if h.Get("Access-Control-Allow-Private-Network") != "true" {
		t.Fatal("no private network allowance")
	}
	if !strings.Contains(h.Get("Vary"), "Origin") {
		t.Fatalf("Vary %q", h.Get("Vary"))
	}
	// Another origin's preflight is refused, and so is one with no origin.
	wantError(t, e.do(t, "OPTIONS", "/api/v1/volume", nil, "Origin", "https://evil.example",
		"Access-Control-Request-Method", "PUT"), 403, "forbidden")
	wantError(t, e.do(t, "OPTIONS", "/api/v1/volume", nil), 405, "method_not_allowed")
}

func TestHostGuard(t *testing.T) {
	t.Parallel()
	e := setup(t, true, "")
	port := strings.TrimPrefix(e.base, "http://127.0.0.1:")
	for _, host := range []string{"evil.example", "evil.example:" + port, "127.0.0.1", "127.0.0.1:1", "localhost", "[::1]:" + port, "127.0.0.1.evil.example:" + port} {
		for _, p := range []string{"/api/v1/device", "/app/index.html", "/cache/" + cache.ID("x")} {
			wantError(t, e.do(t, "GET", p, nil, "Host", host), 403, "forbidden")
		}
	}
	wantStatus(t, e.do(t, "GET", "/api/v1/device", nil, "Host", "localhost:"+port), 200)
	wantStatus(t, e.do(t, "GET", "/api/v1/device", nil, "Host", "127.0.0.1:"+port), 200)
}

func TestTokenChangesOnEachStart(t *testing.T) {
	t.Parallel()
	e1 := setup(t, false, "")
	e2 := setup(t, false, "")
	if e1.token == e2.token {
		t.Fatal("two servers share a token")
	}
	raw, err := base64.RawURLEncoding.DecodeString(e1.token)
	if err != nil || len(raw) != 32 {
		t.Fatalf("token is not 32 random bytes, base64url: %v len %d", err, len(raw))
	}
	// Starting again on one Server changes the token; a second Start while running is refused.
	s := New(Options{Ops: device.NewFake()})
	before := s.Token()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if s.Token() == before {
		t.Fatal("Start kept the old token")
	}
	if _, err := s.Start(ctx); err == nil {
		t.Fatal("second Start succeeded")
	}
	// The old run's token does not open the new run.
	e2.token = e1.token
	wantError(t, e2.do(t, "GET", "/api/v1/device", nil), 401, "unauthorized")
}

func TestListensOnLoopbackOnly(t *testing.T) {
	t.Parallel()
	e := setup(t, false, "")
	if !strings.HasPrefix(e.base, "http://127.0.0.1:") {
		t.Fatalf("base %q", e.base)
	}
}

func TestDeviceAndTime(t *testing.T) {
	t.Parallel()
	e := setup(t, true, "")
	b := wantStatus(t, e.do(t, "GET", "/api/v1/device", nil), 200)
	var raw map[string]any
	json.Unmarshal([]byte(b), &raw)
	for _, k := range []string{"device_id", "hostname", "platform", "agent_version", "bundle_version"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("device has no %q: %s", k, b)
		}
	}
	if raw["hostname"] != "lobby" || raw["bundle_version"] != "7" {
		t.Fatalf("device %s", b)
	}
	b = wantStatus(t, e.do(t, "GET", "/api/v1/time", nil), 200)
	var tm struct {
		ISO      string `json:"iso"`
		UnixMS   int64  `json:"unix_ms"`
		Timezone string `json:"timezone"`
	}
	if err := json.Unmarshal([]byte(b), &tm); err != nil {
		t.Fatal(err)
	}
	if tm.ISO != "2031-02-03T04:05:06.789Z" || tm.UnixMS != time.Date(2031, 2, 3, 4, 5, 6, 789e6, time.UTC).UnixMilli() || tm.Timezone != "UTC" {
		t.Fatalf("time %s", b)
	}
	wantError(t, e.do(t, "POST", "/api/v1/device", nil), 405, "method_not_allowed")
	wantError(t, e.do(t, "GET", "/api/v1/nothing", nil), 404, "not_found")
	wantError(t, e.do(t, "GET", "/api/v1/device/extra", nil), 404, "not_found")
}

func TestCacheEndpoints(t *testing.T) {
	t.Parallel()
	e := setup(t, false, "")
	url := e.media.URL + "/clip.mp4"
	id := cache.ID(url)

	b := wantStatus(t, e.do(t, "GET", "/api/v1/cache", nil), 200)
	if !strings.Contains(b, `"items":[]`) {
		t.Fatalf("empty list: %s", b)
	}

	b = wantStatus(t, e.do(t, "POST", "/api/v1/cache", jsonBody(`{"url":"`+url+`"}`)), 200)
	var it struct {
		ID, URL, SHA256, FileURL string
		Size                     int64
	}
	var raw map[string]any
	json.Unmarshal([]byte(b), &raw)
	it.ID, _ = raw["id"].(string)
	it.FileURL, _ = raw["file_url"].(string)
	it.Size = int64(raw["size"].(float64))
	if it.ID != id || it.FileURL != "/cache/"+id || it.Size != 1000 || raw["sha256"] == "" || raw["url"] != url {
		t.Fatalf("added: %s", b)
	}
	// Adding again is the same file.
	wantStatus(t, e.do(t, "POST", "/api/v1/cache", jsonBody(`{"url":"`+url+`"}`)), 200)

	b = wantStatus(t, e.do(t, "GET", "/api/v1/cache", nil), 200)
	if !strings.Contains(b, id) {
		t.Fatalf("list: %s", b)
	}

	// With the token, by the API.
	r := e.do(t, "GET", "/api/v1/cache/"+id+"/file", nil)
	body := wantStatus(t, r, 200)
	if len(body) != 1000 || r.Header.Get("Content-Type") != "video/mp4" {
		t.Fatalf("file: %d bytes, type %q", len(body), r.Header.Get("Content-Type"))
	}
	// Without a token, by id, for <video src>.
	r = e.do(t, "GET", "/cache/"+id, nil)
	body = wantStatus(t, r, 200)
	if len(body) != 1000 || r.Header.Get("Content-Type") != "video/mp4" {
		t.Fatalf("public file: %d bytes, type %q", len(body), r.Header.Get("Content-Type"))
	}
	if r.Header.Get("X-Content-Type-Options") != "nosniff" || r.Header.Get("Accept-Ranges") != "bytes" ||
		r.Header.Get("Content-Security-Policy") != "sandbox" {
		t.Fatalf("headers %v", r.Header)
	}

	// Range.
	r = e.do(t, "GET", "/cache/"+id, nil, "Range", "bytes=10-19")
	body = wantStatus(t, r, 206)
	if body != "0123456789" || r.Header.Get("Content-Range") != "bytes 10-19/1000" {
		t.Fatalf("range: %q %q", body, r.Header.Get("Content-Range"))
	}
	r = e.do(t, "GET", "/cache/"+id, nil, "Range", "bytes=-5")
	if body = wantStatus(t, r, 206); body != "56789" {
		t.Fatalf("suffix range %q", body)
	}
	r = e.do(t, "GET", "/cache/"+id, nil, "Range", "bytes=5000-")
	wantStatus(t, r, 416)
	// HEAD.
	r = e.do(t, "HEAD", "/cache/"+id, nil)
	if wantStatus(t, r, 200) != "" || r.Header.Get("Content-Length") != "1000" {
		t.Fatalf("HEAD headers %v", r.Header)
	}
	// Conditional.
	etag := r.Header.Get("ETag")
	if etag == "" {
		t.Fatal("no ETag")
	}
	wantStatus(t, e.do(t, "GET", "/cache/"+id, nil, "If-None-Match", etag), 304)

	// No listing, unknown ids, bad ids.
	for _, p := range []string{"/cache/", "/cache", "/cache/" + strings.Repeat("0", 24), "/cache/" + id + "/x",
		"/cache/..", "/cache/" + strings.ToUpper(id), "/cache/" + id[:23], "/cache/%2e%2e%2fstate"} {
		r := e.do(t, "GET", p, nil)
		if r.StatusCode != 404 {
			t.Errorf("GET %s = %d, want 404", p, r.StatusCode)
		}
	}
	wantError(t, e.do(t, "POST", "/cache/"+id, nil), 405, "method_not_allowed")

	// Delete: the file is gone at once, cleanly.
	wantStatus(t, e.do(t, "DELETE", "/api/v1/cache/"+id, nil), 204)
	wantStatus(t, e.do(t, "DELETE", "/api/v1/cache/"+id, nil), 204)
	wantError(t, e.do(t, "GET", "/cache/"+id, nil), 404, "not_found")
	wantError(t, e.do(t, "GET", "/api/v1/cache/"+id+"/file", nil), 404, "not_found")
	wantError(t, e.do(t, "DELETE", "/api/v1/cache/not-an-id", nil), 400, "bad_request")
}

func TestCacheFileGoneFromDiskIsNotFound(t *testing.T) {
	t.Parallel()
	e := setup(t, false, "")
	ent, err := e.cache.Add(t.Context(), e.media.URL+"/a.mp4")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(ent.LocalPath); err != nil {
		t.Fatal(err)
	}
	wantError(t, e.do(t, "GET", "/cache/"+ent.ID, nil), 404, "not_found")
}

func TestCacheContentTypes(t *testing.T) {
	t.Parallel()
	e := setup(t, false, "")
	for ext, want := range map[string]string{
		".webm": "video/webm", ".png": "image/png", ".jpg": "image/jpeg", ".mp3": "audio/mpeg", ".json": "application/json",
	} {
		ent, err := e.cache.Add(t.Context(), e.media.URL+"/f"+ext+"?sig=1")
		if err != nil {
			t.Fatal(err)
		}
		r := e.do(t, "GET", "/cache/"+ent.ID, nil)
		wantStatus(t, r, 200)
		if got := r.Header.Get("Content-Type"); got != want {
			t.Errorf("%s: type %q, want %q", ext, got, want)
		}
	}
	// No extension: sniffed from the bytes.
	ent, err := e.cache.Add(t.Context(), e.media.URL+"/noext")
	if err != nil {
		t.Fatal(err)
	}
	r := e.do(t, "GET", "/cache/"+ent.ID, nil)
	wantStatus(t, r, 200)
	if got := r.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
		t.Errorf("sniffed type %q", got)
	}
}

func TestCacheAddRefusals(t *testing.T) {
	t.Parallel()
	e := setup(t, false, "")
	for _, body := range []string{`{}`, `{"url":""}`, `{"url":"file:///etc/passwd"}`, `{"url":"/relative"}`, `not json`, `{"url":5}`} {
		wantError(t, e.do(t, "POST", "/api/v1/cache", jsonBody(body)), 400, "bad_request")
	}
	// A URL that does not download.
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	wantError(t, e.do(t, "POST", "/api/v1/cache", jsonBody(`{"url":"`+dead.URL+`/x.mp4"}`)), 502, "download_failed")
	// Body limit.
	big := `{"url":"http://x/` + strings.Repeat("a", 64<<10) + `"}`
	wantError(t, e.do(t, "POST", "/api/v1/cache", jsonBody(big)), 413, "too_large")
	wantError(t, e.do(t, "PUT", "/api/v1/cache", nil), 405, "method_not_allowed")
}

func TestScreenshot(t *testing.T) {
	t.Parallel()
	e := setup(t, false, "")
	r := e.do(t, "POST", "/api/v1/screenshot", nil)
	body := wantStatus(t, r, 200)
	if r.Header.Get("Content-Type") != "image/png" || body != string(e.dev.Screen) {
		t.Fatalf("screenshot: %q %q", r.Header.Get("Content-Type"), body)
	}
	wantError(t, e.do(t, "GET", "/api/v1/screenshot", nil), 405, "method_not_allowed")
	e.dev.Err = device.ErrUnsupported
	wantError(t, e.do(t, "POST", "/api/v1/screenshot", nil), 501, "unsupported")
	e.dev.Err = errors.New("grim failed")
	wantError(t, e.do(t, "POST", "/api/v1/screenshot", nil), 500, "device_error")
}

func TestVolume(t *testing.T) {
	t.Parallel()
	e := setup(t, false, "")
	if b := wantStatus(t, e.do(t, "GET", "/api/v1/volume", nil), 200); strings.TrimSpace(b) != `{"volume":50}` {
		t.Fatalf("volume %s", b)
	}
	if b := wantStatus(t, e.do(t, "PUT", "/api/v1/volume", jsonBody(`{"volume":0}`)), 200); strings.TrimSpace(b) != `{"volume":0}` {
		t.Fatalf("set volume %s", b)
	}
	wantStatus(t, e.do(t, "PUT", "/api/v1/volume", jsonBody(`{"volume":100}`)), 200)
	if e.dev.VolumeNow != 100 {
		t.Fatalf("device volume %d", e.dev.VolumeNow)
	}
	for _, body := range []string{`{}`, `{"volume":-1}`, `{"volume":101}`, `{"volume":"loud"}`, `{"volume":1.5}`, `[`, ``} {
		wantError(t, e.do(t, "PUT", "/api/v1/volume", jsonBody(body)), 400, "bad_request")
	}
	if e.dev.VolumeNow != 100 {
		t.Fatalf("a refused PUT changed the volume to %d", e.dev.VolumeNow)
	}
	wantError(t, e.do(t, "POST", "/api/v1/volume", nil), 405, "method_not_allowed")
	e.dev.Err = device.ErrUnsupported
	wantError(t, e.do(t, "GET", "/api/v1/volume", nil), 501, "unsupported")
	wantError(t, e.do(t, "PUT", "/api/v1/volume", jsonBody(`{"volume":5}`)), 501, "unsupported")
}

func TestDisplayPower(t *testing.T) {
	t.Parallel()
	e := setup(t, false, "")
	if b := wantStatus(t, e.do(t, "GET", "/api/v1/display/power", nil), 200); strings.TrimSpace(b) != `{"on":true}` {
		t.Fatalf("power %s", b)
	}
	if b := wantStatus(t, e.do(t, "PUT", "/api/v1/display/power", jsonBody(`{"on":false}`)), 200); strings.TrimSpace(b) != `{"on":false}` {
		t.Fatalf("set power %s", b)
	}
	if e.dev.PowerOn {
		t.Fatal("display still on")
	}
	for _, body := range []string{`{}`, `{"on":"yes"}`, `{"on":null}`, `nope`} {
		wantError(t, e.do(t, "PUT", "/api/v1/display/power", jsonBody(body)), 400, "bad_request")
	}
	wantError(t, e.do(t, "DELETE", "/api/v1/display/power", nil), 405, "method_not_allowed")
	wantError(t, e.do(t, "GET", "/api/v1/display", nil), 404, "not_found")
	e.dev.Err = errors.New("boom")
	wantError(t, e.do(t, "GET", "/api/v1/display/power", nil), 500, "device_error")
}

func TestPanel(t *testing.T) {
	t.Parallel()
	e := setup(t, false, "")
	br := 60
	e.panel.state = panels.State{Power: "on", Input: "hdmi1", Brightness: &br}
	b := wantStatus(t, e.do(t, "GET", "/api/v1/panel", nil), 200)
	var got map[string]any
	json.Unmarshal([]byte(b), &got)
	if got["power"] != "on" || got["input"] != "hdmi1" || got["brightness"] != float64(60) || got["volume"] != nil || got["muted"] != nil {
		t.Fatalf("panel status %s", b)
	}
	wantStatus(t, e.do(t, "POST", "/api/v1/panel", jsonBody(`{"command":"input","value":"hdmi2"}`)), 200)
	wantStatus(t, e.do(t, "POST", "/api/v1/panel", jsonBody(`{"command":"power","value":"off"}`)), 200)
	if len(e.panel.did) != 2 || e.panel.did[0] != [2]string{"input", "hdmi2"} || e.panel.did[1] != [2]string{"power", "off"} {
		t.Fatalf("panel did %v", e.panel.did)
	}
	wantError(t, e.do(t, "POST", "/api/v1/panel", jsonBody(`{"value":"x"}`)), 400, "bad_request")
	wantError(t, e.do(t, "POST", "/api/v1/panel", jsonBody(`x`)), 400, "bad_request")
	wantError(t, e.do(t, "PUT", "/api/v1/panel", nil), 405, "method_not_allowed")
	e.panel.err = fmt.Errorf("input: %w", panels.ErrUnsupported)
	wantError(t, e.do(t, "POST", "/api/v1/panel", jsonBody(`{"command":"input","value":"vga"}`)), 501, "unsupported")
	e.panel.err = panels.ErrTimeout
	wantError(t, e.do(t, "GET", "/api/v1/panel", nil), 504, "device_error")
	e.panel.err = errors.New("serial gone")
	wantError(t, e.do(t, "GET", "/api/v1/panel", nil), 500, "device_error")
	e.panel.err = fmt.Errorf("wrapped: %w", ErrNoPanel)
	wantError(t, e.do(t, "GET", "/api/v1/panel", nil), 409, "no_panel")
	wantError(t, e.do(t, "POST", "/api/v1/panel", jsonBody(`{"command":"powerOn"}`)), 409, "no_panel")
}

func TestNoPanelIs409(t *testing.T) {
	t.Parallel()
	s := New(Options{Ops: device.NewFake()})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	base, err := s.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"GET", "POST"} {
		req, _ := http.NewRequest(m, base+"/api/v1/panel", strings.NewReader(`{"command":"power"}`))
		req.Header.Set("Authorization", "Bearer "+s.Token())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		wantError(t, resp, 409, "no_panel")
		resp.Body.Close()
	}
	// Endpoints whose part is not wired answer 503.
	req, _ := http.NewRequest("GET", base+"/api/v1/cache", nil)
	req.Header.Set("Authorization", "Bearer "+s.Token())
	resp, _ := http.DefaultClient.Do(req)
	wantError(t, resp, 503, "unavailable")
	resp.Body.Close()
}

func TestStoreEndpoints(t *testing.T) {
	t.Parallel()
	e := setup(t, false, "")
	wantError(t, e.do(t, "GET", "/api/v1/store/k", nil), 404, "not_found")
	wantStatus(t, e.do(t, "PUT", "/api/v1/store/k", strings.NewReader("hello\x00world")), 204)
	r := e.do(t, "GET", "/api/v1/store/k", nil)
	if b := wantStatus(t, r, 200); b != "hello\x00world" {
		t.Fatalf("value %q", b)
	}
	if r.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("type %q", r.Header.Get("Content-Type"))
	}
	wantStatus(t, e.do(t, "PUT", "/api/v1/store/k", strings.NewReader("two")), 204)
	if b := wantStatus(t, e.do(t, "GET", "/api/v1/store/k", nil), 200); b != "two" {
		t.Fatalf("replaced %q", b)
	}
	wantStatus(t, e.do(t, "DELETE", "/api/v1/store/k", nil), 204)
	wantStatus(t, e.do(t, "DELETE", "/api/v1/store/k", nil), 204)
	wantError(t, e.do(t, "GET", "/api/v1/store/k", nil), 404, "not_found")
	wantError(t, e.do(t, "POST", "/api/v1/store/k", nil), 405, "method_not_allowed")
	wantError(t, e.do(t, "GET", "/api/v1/store", nil), 404, "not_found")
	wantError(t, e.do(t, "GET", "/api/v1/store/a/b", nil), 404, "not_found")

	// Limits: 64 KiB exactly fits; one byte more does not and changes nothing.
	wantStatus(t, e.do(t, "PUT", "/api/v1/store/big", bytes.NewReader(bytes.Repeat([]byte("v"), 64<<10))), 204)
	wantError(t, e.do(t, "PUT", "/api/v1/store/big", bytes.NewReader(bytes.Repeat([]byte("w"), 64<<10+1))), 413, "too_large")
	if b := wantStatus(t, e.do(t, "GET", "/api/v1/store/big", nil), 200); len(b) != 64<<10 || b[0] != 'v' {
		t.Fatalf("a refused write changed the value")
	}
	// Keys.
	for _, k := range []string{"a%20b", strings.Repeat("k", 129), "a%2Fb", "..", "%2e%2e", "a%00b"} {
		r := e.do(t, "PUT", "/api/v1/store/"+k, strings.NewReader("x"))
		if r.StatusCode != 400 && r.StatusCode != 404 {
			t.Errorf("key %q: status %d", k, r.StatusCode)
		}
	}
	wantError(t, e.do(t, "PUT", "/api/v1/store/"+strings.Repeat("k", 129), strings.NewReader("x")), 400, "bad_key")
	wantStatus(t, e.do(t, "PUT", "/api/v1/store/"+strings.Repeat("k", 128), strings.NewReader("x")), 204)
}

func TestStoreFull(t *testing.T) {
	t.Parallel()
	e := setup(t, false, "")
	full := bytes.Repeat([]byte("v"), 64<<10)
	for i := 0; i < 80; i++ {
		wantStatus(t, e.do(t, "PUT", fmt.Sprintf("/api/v1/store/k%d", i), bytes.NewReader(full)), 204)
	}
	wantError(t, e.do(t, "PUT", "/api/v1/store/extra", strings.NewReader("x")), 507, "store_full")
	wantStatus(t, e.do(t, "PUT", "/api/v1/store/k0", strings.NewReader("x")), 204)
}

func TestBundleServing(t *testing.T) {
	t.Parallel()
	e := setup(t, true, "")
	cases := map[string]string{
		"/app/index.html":      "text/html; charset=utf-8",
		"/app/":                "text/html; charset=utf-8",
		"/app":                 "text/html; charset=utf-8",
		"/app/js/app.js":       "text/javascript; charset=utf-8",
		"/app/css/site.css":    "text/css; charset=utf-8",
		"/app/img/logo.svg":    "image/svg+xml",
		"/app/wasm/mod.wasm":   "application/wasm",
		"/app/fonts/a.woff2":   "font/woff2",
		"/app/manifest.json":   "application/json",
		"/app/media/clip.webm": "video/webm",
		"/app/sub/index.html":  "text/html; charset=utf-8",
	}
	for p, ct := range cases {
		r := e.do(t, "GET", p, nil)
		wantStatus(t, r, 200)
		if got := r.Header.Get("Content-Type"); got != ct {
			t.Errorf("%s: Content-Type %q, want %q", p, got, ct)
		}
		if r.Header.Get("Cache-Control") != "no-cache" || r.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: headers %v", p, r.Header)
		}
	}
	// Needs no token (it is the page itself) and serves the right bytes.
	if b := wantStatus(t, e.do(t, "GET", "/app/index.html", nil), 200); b != "<html>hello</html>" {
		t.Fatalf("index %q", b)
	}
	// Conditional and range requests work.
	r := e.do(t, "GET", "/app/js/app.js", nil, "Range", "bytes=0-6")
	if b := wantStatus(t, r, 206); b != "console" {
		t.Fatalf("range %q", b)
	}
	r = e.do(t, "HEAD", "/app/index.html", nil)
	wantStatus(t, r, 200)
	wantStatus(t, e.do(t, "GET", "/app/index.html", nil, "If-Modified-Since", time.Now().Add(24*time.Hour).UTC().Format(http.TimeFormat)), 304)

	// No listings, no directory fallbacks except the root.
	for _, p := range []string{"/app/js", "/app/js/", "/app/img/", "/app/secret/", "/app/sub", "/app/nope.html", "/app/js/nope.js"} {
		r := e.do(t, "GET", p, nil)
		if r.StatusCode != 404 {
			t.Errorf("GET %s = %d, want 404", p, r.StatusCode)
		}
		if b := readAll(t, r); strings.Contains(b, "app.js") {
			t.Errorf("GET %s listed files: %s", p, b)
		}
	}
	wantError(t, e.do(t, "POST", "/app/index.html", nil), 405, "method_not_allowed")
	wantError(t, e.do(t, "GET", "/other", nil), 404, "not_found")
}

func TestBundleTraversalRefused(t *testing.T) {
	t.Parallel()
	e := setup(t, true, "")
	secret := filepath.Join(filepath.Dir(e.state.Path("x")), "secret.txt")
	if err := os.WriteFile(secret, []byte("TOP SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir, _ := e.bundle.Current()
	// A symlink inside the bundle that points out must not be followed.
	if err := os.Symlink(secret, filepath.Join(dir, "link.txt")); err != nil {
		t.Skipf("no symlinks: %v", err)
	}
	if err := os.Symlink(filepath.Dir(secret), filepath.Join(dir, "linkdir")); err != nil {
		t.Fatal(err)
	}
	paths := []string{
		"/app/../secret.txt", "/app/../../secret.txt", "/app/%2e%2e/secret.txt", "/app/%2e%2e%2fsecret.txt",
		"/app/..%2fsecret.txt", "/app/js/../../secret.txt", "/app/js/..%2f..%2fsecret.txt", "/app/..%5csecret.txt",
		"/app/js\\..\\..\\secret.txt", "/app//etc/passwd", "/app/%2fetc/passwd", "/app/%00", "/app/index.html%00.png",
		"/app/./index.html/..", "/app/link.txt", "/app/linkdir/secret.txt", "/app/%2e%2e", "/app/.%2e/secret.txt",
	}
	addr := strings.TrimPrefix(e.base, "http://")
	for _, p := range paths {
		// Raw requests, so the client does not tidy the path first.
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", p, addr)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			conn.Close()
			t.Errorf("%s: %v", p, err)
			continue
		}
		b, _ := io.ReadAll(resp.Body)
		conn.Close()
		if strings.Contains(string(b), "TOP SECRET") || strings.Contains(string(b), "root:") {
			t.Errorf("%s leaked a file: %q", p, b)
		}
		if resp.StatusCode == 200 && !strings.Contains(string(b), "hello") {
			t.Errorf("%s: status 200 with %q", p, b)
		}
	}
	// And through the client, for the cleaned forms.
	for _, p := range []string{"/app/../secret.txt", "/app/%2e%2e/secret.txt"} {
		r := e.do(t, "GET", p, nil)
		if b := readAll(t, r); strings.Contains(b, "TOP SECRET") {
			t.Errorf("%s leaked: %q", p, b)
		}
	}
}

func TestNoBundleInstalled(t *testing.T) {
	t.Parallel()
	e := setup(t, false, "")
	wantError(t, e.do(t, "GET", "/app/index.html", nil), 404, "no_app")
	wantError(t, e.do(t, "GET", "/app/", nil), 404, "no_app")
	b := wantStatus(t, e.do(t, "GET", "/api/v1/device", nil), 200)
	if strings.Contains(b, "bundle_version") {
		t.Fatalf("device reports a bundle: %s", b)
	}
}

func TestAppURL(t *testing.T) {
	t.Parallel()
	e := setup(t, true, "")
	decode := func(u, wantPrefix string) {
		t.Helper()
		const marker = "#mestra-agent="
		i := strings.Index(u, marker)
		if i < 0 || !strings.HasPrefix(u, wantPrefix) || u[:i] != wantPrefix {
			t.Fatalf("url %q, want prefix %q then %s", u, wantPrefix, marker)
		}
		frag := u[i+len(marker):]
		if strings.ContainsAny(frag, "=+/ ") {
			t.Fatalf("fragment is not unpadded base64url: %q", frag)
		}
		raw, err := base64.RawURLEncoding.DecodeString(frag)
		if err != nil {
			t.Fatal(err)
		}
		var v struct{ API, Token string }
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		if v.API != e.base+"/api/v1" || v.Token != e.token {
			t.Fatalf("payload %s", raw)
		}
	}
	decode(e.srv.AppURL(protocol.App{Kind: protocol.AppBundle}), e.base+"/app/index.html")
	decode(e.srv.AppURL(protocol.App{Kind: protocol.AppURL, URL: "https://app.example.com/screen?id=3"}), "https://app.example.com/screen?id=3")
	decode(e.srv.AppURL(protocol.App{Kind: protocol.AppURL, URL: "https://app.example.com/screen#old"}), "https://app.example.com/screen")
	if got := e.srv.AppURL(protocol.App{Kind: protocol.AppNone}); got != "" {
		t.Fatalf("none app: %q", got)
	}
	if got := New(Options{}).AppURL(protocol.App{Kind: protocol.AppBundle}); got != "" {
		t.Fatalf("before Start: %q", got)
	}
	// The fragment really opens the API.
	r := e.do(t, "GET", "/api/v1/device", nil)
	wantStatus(t, r, 200)
}

func TestNormalizeOrigin(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"https://App.Example.com":          "https://app.example.com",
		"https://app.example.com:443/x?y":  "https://app.example.com",
		"http://app.example.com:80":        "http://app.example.com",
		"http://app.example.com:8080/path": "http://app.example.com:8080",
		"https://[::1]:8443/":              "https://[::1]:8443",
		"":                                 "",
		"ftp://x":                          "",
		"app.example.com":                  "",
		"javascript:alert(1)":              "",
	} {
		if got := normalizeOrigin(in); got != want {
			t.Errorf("normalizeOrigin(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBodyLimitOnEveryWrite(t *testing.T) {
	t.Parallel()
	e := setup(t, false, "")
	over := strings.Repeat(" ", 64<<10+1)
	for _, c := range []struct{ method, path string }{
		{"POST", "/api/v1/cache"}, {"PUT", "/api/v1/volume"}, {"PUT", "/api/v1/display/power"},
		{"POST", "/api/v1/panel"}, {"PUT", "/api/v1/store/k"},
	} {
		wantError(t, e.do(t, c.method, c.path, strings.NewReader(over)), 413, "too_large")
	}
	if len(e.dev.Calls()) != 0 || len(e.panel.did) != 0 {
		t.Fatal("an oversized body reached the device")
	}
}

func TestOfflinePage(t *testing.T) {
	t.Parallel()
	e := setup(t, false, appOrigin)
	// No token is needed, and a fragment never reaches the server.
	resp := e.do(t, "GET", "/offline", nil)
	body := wantStatus(t, resp, 200)
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("Content-Type %q", ct)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("Content-Security-Policy %q", csp)
	}
	if !strings.Contains(body, "textContent") || strings.Contains(body, "innerHTML") {
		t.Fatal("the page must set the message as text")
	}
	wantStatus(t, e.do(t, "HEAD", "/offline", nil), 200)
	wantError(t, e.do(t, "POST", "/offline", nil), 405, "method_not_allowed")
	// The same Host and Origin rules as everything else.
	wantError(t, e.do(t, "GET", "/offline", nil, "Host", "evil.example"), 403, "forbidden")
	wantError(t, e.do(t, "GET", "/offline", nil, "Origin", "https://evil.example"), 403, "forbidden")
	wantStatus(t, e.do(t, "GET", "/offline", nil, "Origin", appOrigin), 200)
}

func TestOfflineURL(t *testing.T) {
	t.Parallel()
	e := setup(t, false, "")
	if got := New(Options{}).OfflineURL("x", ""); got != "" {
		t.Fatalf("before Start: %q", got)
	}
	u := e.srv.OfflineURL("Waiting for network & <b>more</b>", "ABCD-1234")
	pu, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	if pu.Scheme+"://"+pu.Host != e.base || pu.Path != "/offline" {
		t.Fatalf("url %q", u)
	}
	q, err := url.ParseQuery(pu.EscapedFragment())
	if err != nil || q.Get("message") != "Waiting for network & <b>more</b>" || q.Get("code") != "ABCD-1234" {
		t.Fatalf("fragment %q: %v", pu.Fragment, err)
	}
	if strings.Contains(e.srv.OfflineURL("hi", ""), "code=") {
		t.Fatal("no code, no code parameter")
	}
}

func TestTimeZoneReported(t *testing.T) {
	t.Parallel()
	zone := func(e *env) string {
		var v struct{ Timezone string }
		json.Unmarshal([]byte(wantStatus(t, e.do(t, "GET", "/api/v1/time", nil), 200)), &v)
		return v.Timezone
	}
	e := setup(t, false, "")
	// Nothing configured: the clock's zone (UTC in this test).
	if got := zone(e); got != "UTC" {
		t.Fatalf("default zone %q", got)
	}
	e.srv.SetTimeZone("Australia/Sydney")
	if got := zone(e); got != "Australia/Sydney" {
		t.Fatalf("configured zone %q", got)
	}
	// An unknown configured zone falls back to the device's.
	e.srv.SetTimeZone("Not/AZone")
	if got := zone(e); got != "UTC" {
		t.Fatalf("unknown zone %q", got)
	}
	e.srv.SetTimeZone("Local")
	if got := zone(e); got != "UTC" {
		t.Fatalf("configured Local reported as %q", got)
	}
	e.srv.SetTimeZone("")
	if got := zone(e); got != "UTC" {
		t.Fatalf("cleared zone %q", got)
	}
}

func TestTimeZoneUnresolvableIsEmpty(t *testing.T) {
	t.Parallel()
	s := New(Options{Ops: device.NewFake(), SystemZone: func() string { return "" }})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	base, err := s.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", base+"/api/v1/time", nil)
	req.Header.Set("Authorization", "Bearer "+s.Token())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var v struct{ Timezone *string }
	json.NewDecoder(resp.Body).Decode(&v)
	if v.Timezone == nil || *v.Timezone != "" {
		t.Fatalf("timezone %v, want empty string", v.Timezone)
	}
}

func TestSystemZoneNeverLocal(t *testing.T) {
	t.Parallel()
	if got := systemZone(time.Now()); got == "Local" {
		t.Fatal("systemZone returned Local")
	}
	if got := systemZone(time.Now().In(time.FixedZone("X", 0))); got != "X" {
		t.Fatalf("got %q", got)
	}
}

// The port is kept across runs (a bundle app's browser storage belongs to an origin that includes it) and
// another one is picked only when the saved one is taken.
func TestPortIsKeptAcrossRuns(t *testing.T) {
	t.Parallel()
	portFile := filepath.Join(t.TempDir(), "local-port")
	start := func() string {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		base, err := New(Options{Ops: device.NewFake(), PortFile: portFile}).Start(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimPrefix(base, "http://127.0.0.1:")
	}
	saved := func() string { b, _ := os.ReadFile(portFile); return strings.TrimSpace(string(b)) }

	// No saved port: a free one is picked and saved.
	first := start()
	if saved() != first {
		t.Fatalf("saved %q, listening on %s", saved(), first)
	}

	// A free saved port is used again.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	free := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	l.Close()
	os.WriteFile(portFile, []byte(free+"\n"), 0o600)
	if got := start(); got != free {
		t.Fatalf("listening on %s, want the saved %s", got, free)
	}

	// The saved port is taken (by the run above, still serving): another is picked and saved.
	if got := start(); got == free || saved() != got {
		t.Fatalf("listening on %s with %s taken; saved %q", got, free, saved())
	}

	// A file that does not name a port is ignored.
	os.WriteFile(portFile, []byte("not a port"), 0o600)
	if got := start(); saved() != got {
		t.Fatalf("saved %q, listening on %s", saved(), got)
	}
}
