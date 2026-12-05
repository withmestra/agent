// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"withmestra.com/agent/fakeserver"
	"withmestra.com/agent/protocol"
)

var epoch = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

// fakeClock is a settable clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type env struct {
	srv    *fakeserver.Server
	ts     *httptest.Server
	clock  *fakeClock // the server's clock
	unauth atomic.Int32
	total  atomic.Int32
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{clock: &fakeClock{t: epoch}}
	e.srv = fakeserver.New(fakeserver.Options{Now: e.clock.Now})
	e.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.total.Add(1)
		rec := httptest.NewRecorder()
		e.srv.ServeHTTP(rec, r)
		if rec.Code == http.StatusUnauthorized {
			e.unauth.Add(1)
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	}))
	t.Cleanup(e.ts.Close)
	return e
}

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// pairDevice runs the pairing handshake and returns a client signed in as the new device.
func (e *env) pairDevice(t *testing.T, devClock func() time.Time) *Client {
	t.Helper()
	ctx := context.Background()
	key := newKey(t)
	c := New(e.ts.URL, key, "", devClock)
	started, err := c.Pair(ctx, protocol.PairRequest{PublicKey: protocol.EncodePublicKey(c.PublicKey()), Platform: "linux-amd64", AgentVersion: "t", Hostname: "h"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := e.srv.Claim(started.Code)
	if err != nil {
		t.Fatal(err)
	}
	res, ok, err := c.PollPair(ctx, started.PairID)
	if err != nil || !ok || res.DeviceID != id {
		t.Fatalf("PollPair = %+v, %v, %v; want device %s", res, ok, err, id)
	}
	return New(e.ts.URL, key, id, devClock)
}

func TestPairingAndEveryRoute(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()

	// Not claimed yet: false, no error.
	key := newKey(t)
	c0 := New(e.ts.URL, key, "", e.clock.Now)
	started, err := c0.Pair(ctx, protocol.PairRequest{PublicKey: protocol.EncodePublicKey(c0.PublicKey()), Platform: "linux-amd64"})
	if err != nil {
		t.Fatal(err)
	}
	if started.PollAfterS <= 0 || started.Code == "" {
		t.Fatalf("started = %+v", started)
	}
	if _, ok, err := c0.PollPair(ctx, started.PairID); ok || err != nil {
		t.Fatalf("unclaimed poll = %v, %v", ok, err)
	}

	c := e.pairDevice(t, e.clock.Now)
	id := c.id

	cfg, err := c.Config(ctx, "")
	if err != nil || cfg.NotModified || cfg.ETag == "" {
		t.Fatalf("Config = %+v, %v", cfg, err)
	}
	var got protocol.Config
	if err := protocol.OpenConfig(cfg.Envelope, e.srv.ServerPublicKeys(), &got); err != nil || got.DeviceID != id || got.Seq != 1 {
		t.Fatalf("config payload = %+v, %v", got, err)
	}
	again, err := c.Config(ctx, cfg.ETag)
	if err != nil || !again.NotModified {
		t.Fatalf("second Config = %+v, %v", again, err)
	}

	cmdID, err := e.srv.Queue(id, protocol.Command{Action: protocol.ActionVolume, Args: []byte(`{"level":30}`)})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := c.Heartbeat(ctx, protocol.Status{AgentVersion: "0.1.0", App: protocol.AppStatus{Kind: "none"}, Update: protocol.UpdateStatus{State: "idle"}})
	if err != nil || signed.TS != e.clock.Now().Unix() {
		t.Fatalf("Heartbeat = %+v, %v", signed, err)
	}
	hb, err := protocol.OpenCommands(signed.Envelope, e.srv.ServerPublicKeys(), id, signed.TS)
	if err != nil || len(hb.Commands) != 1 || hb.Commands[0].ID != cmdID || hb.ConfigETag != cfg.ETag {
		t.Fatalf("heartbeat reply = %+v, %v", hb, err)
	}
	if err := c.Result(ctx, cmdID, protocol.CommandResult{OK: true, Detail: "done"}); err != nil {
		t.Fatal(err)
	}
	if r := e.srv.Results(id); len(r) != 1 || !r[0].OK {
		t.Fatalf("results = %+v", r)
	}
	if err := c.Result(ctx, "nope", protocol.CommandResult{OK: true}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Result for unknown command = %v, want ErrNotFound", err)
	}

	png := []byte("\x89PNG fake")
	if err := c.UploadScreenshot(ctx, cmdID, png); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(e.srv.Upload(cmdID), png) {
		t.Fatal("screenshot not stored")
	}
	logs := []byte{0x1f, 0x8b, 1, 2, 3}
	cmd2, _ := e.srv.Queue(id, protocol.Command{Action: protocol.ActionLogs})
	if err := c.UploadLogs(ctx, cmd2, logs); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(e.srv.Upload(cmd2), logs) {
		t.Fatal("logs not stored")
	}
	if err := c.UploadScreenshot(ctx, cmdID, make([]byte, protocol.MaxScreenshotBytes+1)); err == nil {
		t.Fatal("oversized screenshot was sent")
	}

	if _, ok, err := c.Release(ctx, "linux-amd64"); ok || err != nil {
		t.Fatalf("Release with none = %v, %v", ok, err)
	}
	rel := protocol.Release{Version: "0.1.1", Platform: "linux-amd64", URL: "https://cdn.example.com/a", SHA256: strings.Repeat("a", 64), Size: 10}
	if err := e.srv.PublishRelease(rel); err != nil {
		t.Fatal(err)
	}
	renv, ok, err := c.Release(ctx, "linux-amd64")
	if err != nil || !ok {
		t.Fatalf("Release = %v, %v", ok, err)
	}
	var gotRel protocol.Release
	if err := protocol.OpenRelease(renv, []ed25519.PublicKey{e.srv.ReleasePublicKey()}, &gotRel); err != nil || gotRel.Version != "0.1.1" {
		t.Fatalf("release payload = %+v, %v", gotRel, err)
	}
	if e.unauth.Load() != 0 {
		t.Fatalf("%d requests were refused", e.unauth.Load())
	}
}

func TestPollPairExpired(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := New(e.ts.URL, newKey(t), "", e.clock.Now)
	started, err := c.Pair(context.Background(), protocol.PairRequest{PublicKey: protocol.EncodePublicKey(c.PublicKey()), Platform: "linux-amd64"})
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Add(fakeserver.PairCodeTTL)
	if _, _, err := c.PollPair(context.Background(), started.PairID); !errors.Is(err, ErrPairExpired) {
		t.Fatalf("PollPair = %v, want ErrPairExpired", err)
	}
}

func TestClockSkewIsCorrectedOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// The device clock is two hours ahead of the server's.
	dev := &fakeClock{t: epoch.Add(2 * time.Hour)}
	c := e.pairDevice(t, func() time.Time { return dev.Now() })
	if e.unauth.Load() != 1 {
		// Pairing's poll is signed too: it was refused once, then retried with the offset.
		t.Fatalf("refusals after pairing = %d, want 1", e.unauth.Load())
	}
	ctx := context.Background()
	before := e.total.Load()
	// A new client with no offset: the first signed call is refused, the retry succeeds.
	fresh := New(e.ts.URL, c.key, c.id, func() time.Time { return dev.Now() })
	if _, err := fresh.Config(ctx, ""); err != nil {
		t.Fatalf("Config under skew: %v", err)
	}
	if got := e.total.Load() - before; got != 2 || e.unauth.Load() != 2 {
		t.Fatalf("requests = %d, refusals = %d; want exactly one refused attempt and one retry", got, e.unauth.Load())
	}
	if off := fresh.ClockOffset(); off != -2*time.Hour {
		t.Fatalf("offset = %v, want -2h", off)
	}
	// The offset is kept: later calls succeed first time, and follow the device clock.
	before = e.total.Load()
	dev.Add(time.Hour)
	e.clock.Add(time.Hour)
	if _, err := fresh.Heartbeat(ctx, protocol.Status{}); err != nil {
		t.Fatal(err)
	}
	if got := e.total.Load() - before; got != 1 || e.unauth.Load() != 2 {
		t.Fatalf("later request took %d attempts", got)
	}
	// A heartbeat that needed the clock retry returns the retry's timestamp, which is what the server's
	// signed reply names.
	retried := New(e.ts.URL, c.key, c.id, func() time.Time { return dev.Now() })
	signed, err := retried.Heartbeat(ctx, protocol.Status{})
	if err != nil {
		t.Fatal(err)
	}
	if signed.TS != e.clock.Now().Unix() {
		t.Fatalf("reply ts %d, want the corrected %d", signed.TS, e.clock.Now().Unix())
	}
	if _, err := protocol.OpenCommands(signed.Envelope, e.srv.ServerPublicKeys(), c.id, signed.TS); err != nil {
		t.Fatalf("reply to the retried heartbeat: %v", err)
	}
}

func TestClockStillWrongAfterRetryIsAnError(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Date", epoch.UTC().Format(http.TimeFormat))
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"error":"clock"}`))
	}))
	defer ts.Close()
	c := New(ts.URL, newKey(t), "dev", func() time.Time { return epoch.Add(time.Hour) })
	_, err := c.Heartbeat(context.Background(), protocol.Status{})
	var se *StatusError
	if !errors.As(err, &se) || se.Status != 401 || se.Code != "clock" {
		t.Fatalf("err = %v, want a 401 clock StatusError", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2 (one retry only)", calls.Load())
	}
}

func TestUnknownDevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := New(e.ts.URL, newKey(t), "dev-nobody", e.clock.Now)
	if _, err := c.Config(context.Background(), ""); !errors.Is(err, ErrUnknownDevice) {
		t.Fatalf("Config = %v, want ErrUnknownDevice", err)
	}
}

func TestServerErrorsAreTemporary(t *testing.T) {
	t.Parallel()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/agent/v1/pair" {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"bad_request","message":"no"}`))
			return
		}
		w.WriteHeader(503)
	}))
	defer ts.Close()
	c := New(ts.URL, newKey(t), "dev", epochNow)
	_, err := c.Heartbeat(context.Background(), protocol.Status{})
	var se *StatusError
	if !errors.As(err, &se) || !se.Temporary() {
		t.Fatalf("503: err = %v", err)
	}
	_, err = c.Pair(context.Background(), protocol.PairRequest{})
	if !errors.As(err, &se) || se.Temporary() || se.Code != "bad_request" || se.Message != "no" {
		t.Fatalf("400: err = %v", err)
	}
}

func epochNow() time.Time { return epoch }

func TestOversizedReplyRefused(t *testing.T) {
	t.Parallel()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte(" "), maxJSONReply+1))
	}))
	defer ts.Close()
	c := New(ts.URL, newKey(t), "dev", epochNow)
	if err := c.Result(context.Background(), "c1", protocol.CommandResult{}); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("err = %v, want a size refusal", err)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer other.Close()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer ts.Close()
	c := New(ts.URL, newKey(t), "dev", epochNow)
	if _, err := c.Heartbeat(context.Background(), protocol.Status{}); err == nil {
		t.Fatal("redirect was treated as success")
	}
	if hits.Load() != 0 {
		t.Fatal("the redirect was followed")
	}
}

func TestDefaultProxyIsFromEnvironment(t *testing.T) {
	t.Parallel()
	c := New("https://example.com", newKey(t), "", epochNow)
	got := reflect.ValueOf(c.transport().Proxy).Pointer()
	want := reflect.ValueOf(http.ProxyFromEnvironment).Pointer()
	if got != want {
		t.Fatal("the default proxy function is not http.ProxyFromEnvironment")
	}
}

func TestRequestsGoThroughTheProxy(t *testing.T) {
	t.Parallel()
	var seen atomic.Value
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.Method + " " + r.URL.String())
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"pair_id":"p1","code":"123456","poll_after_s":5}`))
	}))
	defer proxy.Close()
	pu, _ := url.Parse(proxy.URL)
	// The target does not exist: only the proxy can answer.
	c := New("http://pair.invalid:8080", newKey(t), "", epochNow)
	c.SetProxy(http.ProxyURL(pu))
	started, err := c.Pair(context.Background(), protocol.PairRequest{PublicKey: "x"})
	if err != nil || started.Code != "123456" {
		t.Fatalf("Pair = %+v, %v", started, err)
	}
	if got := seen.Load(); got != "POST http://pair.invalid:8080/agent/v1/pair" {
		t.Fatalf("proxy saw %v", got)
	}
}

func TestValidateBaseURL(t *testing.T) {
	t.Parallel()
	for u, ok := range map[string]bool{
		"https://agent.example.com":      true,
		"https://agent.example.com:8443": true,
		"http://127.0.0.1:8080":          true,
		"http://localhost:9":             true,
		"http://[::1]:9":                 true,
		"http://agent.example.com":       false,
		"http://127.0.0.1.example.com":   false,
		"ftp://agent.example.com":        false,
		"https://":                       false,
		"https://u:p@agent.example.com":  false,
		"https://agent.example.com/?x=1": false,
		"https://agent.example.com/":     true,
		"https://agent.example.com/x":    false,
		"agent.example.com":              false,
		"":                               false,
	} {
		if err := ValidateBaseURL(u); (err == nil) != ok {
			t.Errorf("ValidateBaseURL(%q) = %v, want ok=%v", u, err, ok)
		}
	}
}

func TestConfigRemoved(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.pairDevice(t, e.clock.Now)
	if err := e.srv.Remove(c.id); err != nil {
		t.Fatal(err)
	}
	rep, err := c.Config(context.Background(), "")
	if err != nil || !rep.Removed {
		t.Fatalf("Config = %+v, %v, want Removed", rep, err)
	}
	got, err := protocol.OpenRemoval(rep.Envelope, e.srv.ServerPublicKeys())
	if err != nil || got != c.id {
		t.Fatalf("OpenRemoval = %q, %v", got, err)
	}
}

func TestPairRefusesAMalformedReply(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"no code":       `{"pair_id":"p1","code":"","poll_after_s":5}`,
		"bad id":        `{"pair_id":"p 1","code":"1","poll_after_s":5}`,
		"poll too soon": `{"pair_id":"p1","code":"1","poll_after_s":0}`,
		"poll too late": `{"pair_id":"p1","code":"1","poll_after_s":61}`,
		"code too long": `{"pair_id":"p1","code":"` + strings.Repeat("1", 33) + `","poll_after_s":5}`,
	} {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(201)
			_, _ = w.Write([]byte(body))
		}))
		c := New(ts.URL, newKey(t), "", epochNow)
		if _, err := c.Pair(context.Background(), protocol.PairRequest{}); !errors.Is(err, ErrBadReply) {
			t.Errorf("%s: err = %v, want ErrBadReply", name, err)
		}
		ts.Close()
	}
}

func TestNotFoundOnPair(t *testing.T) {
	t.Parallel()
	ts := httptest.NewServer(http.NotFoundHandler())
	defer ts.Close()
	c := New(ts.URL, newKey(t), "", epochNow)
	if _, err := c.Pair(context.Background(), protocol.PairRequest{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}
