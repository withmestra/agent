// SPDX-License-Identifier: Apache-2.0

package fakeserver

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"withmestra.com/agent/protocol"
)

// clock is a fake clock the tests move by hand.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func genKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

type env struct {
	srv        *Server
	clk        *clock
	serverKey  ed25519.PrivateKey
	releaseKey ed25519.PrivateKey
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{
		clk:        &clock{t: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)},
		serverKey:  genKey(t),
		releaseKey: genKey(t),
	}
	e.srv = New(Options{ServerKey: e.serverKey, ReleaseKey: e.releaseKey, Now: e.clk.Now})
	return e
}

// client is a hand-rolled signed device client that talks to the handler directly.
type client struct {
	t      *testing.T
	e      *env
	key    ed25519.PrivateKey
	id     string // device id, or pair id before pairing
	offset int64  // seconds added to the timestamp
}

func (e *env) newClient(t *testing.T) *client {
	return &client{t: t, e: e, key: genKey(t)}
}

func (c *client) do(method, target string, body []byte) *httptest.ResponseRecorder {
	return c.doAs(c.id, c.key, method, target, body)
}

func (c *client) doAs(id string, key ed25519.PrivateKey, method, target string, body []byte) *httptest.ResponseRecorder {
	c.t.Helper()
	req := httptest.NewRequest(method, protocol.BasePath+target, bytes.NewReader(body))
	ts := c.e.clk.Now().Unix() + c.offset
	req.Header.Set("Agent-Signature", protocol.SignRequest(key, id, ts, method, protocol.BasePath+target, body))
	return c.serve(req)
}

func (c *client) serve(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	c.e.srv.ServeHTTP(rec, req)
	return rec
}

func jsonBody(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return v
}

func wantStatus(t *testing.T, rec *httptest.ResponseRecorder, status int) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status %d, want %d; body %q", rec.Code, status, rec.Body.String())
	}
}

func wantError(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	wantStatus(t, rec, status)
	if got := decode[errorBody](t, rec).Error; got != code {
		t.Fatalf("error %q, want %q", got, code)
	}
}

// start begins pairing and returns the code.
func (c *client) start() string {
	c.t.Helper()
	req := httptest.NewRequest("POST", protocol.BasePath+"/pair", bytes.NewReader(jsonBody(c.t, protocol.PairRequest{
		PublicKey: protocol.EncodePublicKey(c.key.Public().(ed25519.PublicKey)), Platform: "linux-amd64",
		AgentVersion: "0.1.0", Hostname: "lobby-1",
	})))
	rec := c.serve(req)
	wantStatus(c.t, rec, 201)
	st := decode[protocol.PairStarted](c.t, rec)
	if st.PollAfterS <= 0 {
		c.t.Fatalf("poll_after_s %d", st.PollAfterS)
	}
	c.id = st.PairID
	return st.Code
}

// pair runs the whole pairing and leaves c.id as the device id.
func (c *client) pair() string {
	c.t.Helper()
	code := c.start()
	wantStatus(c.t, c.do("GET", "/pair/"+c.id, nil), 202)
	devID, err := c.e.srv.Claim(code)
	if err != nil {
		c.t.Fatal(err)
	}
	rec := c.do("GET", "/pair/"+c.id, nil)
	wantStatus(c.t, rec, 200)
	if got := decode[protocol.PairResult](c.t, rec); got.DeviceID != devID {
		c.t.Fatalf("device id %q, want %q", got.DeviceID, devID)
	}
	c.id = devID
	return devID
}

func (c *client) config() (protocol.Config, *httptest.ResponseRecorder) {
	c.t.Helper()
	rec := c.do("GET", "/config", nil)
	wantStatus(c.t, rec, 200)
	var cfg protocol.Config
	keys := c.e.srv.ServerPublicKeys()
	if err := protocol.OpenConfig(decode[protocol.Envelope](c.t, rec), keys, &cfg); err != nil {
		c.t.Fatalf("open config: %v", err)
	}
	return cfg, rec
}

func (c *client) heartbeat() protocol.HeartbeatReply {
	c.t.Helper()
	rec := c.do("POST", "/heartbeat", jsonBody(c.t, protocol.Heartbeat{Status: protocol.Status{AgentVersion: "0.1.0",
		App: protocol.AppStatus{Kind: "none"}, Update: protocol.UpdateStatus{State: "idle"}}}))
	wantStatus(c.t, rec, 200)
	return decode[protocol.HeartbeatReply](c.t, rec)
}

func TestPairingHappyPath(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.newClient(t)
	code := c.start()
	if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
		t.Fatalf("code %q is not 6 digits", code)
	}
	pairID := c.id
	wantStatus(t, c.do("GET", "/pair/"+pairID, nil), 202)
	devID, err := e.srv.Claim(code)
	if err != nil {
		t.Fatal(err)
	}
	rec := c.do("GET", "/pair/"+pairID, nil)
	wantStatus(t, rec, 200)
	got := decode[protocol.PairResult](t, rec)
	if got.DeviceID != devID || len(got.ServerKeys) != 1 || got.ServerKeys[0] != protocol.EncodePublicKey(e.serverKey.Public().(ed25519.PublicKey)) {
		t.Fatalf("pair result %+v", got)
	}
	// Polling again after the claim says the same.
	wantStatus(t, c.do("GET", "/pair/"+pairID, nil), 200)
	// A code is claimed once.
	if _, err := e.srv.Claim(code); err != ErrUnknownCode {
		t.Fatalf("second claim: %v", err)
	}
	// The device can fetch its first config straight away: no app, seq 1.
	c.id = devID
	cfg, _ := c.config()
	if cfg.DeviceID != devID || cfg.Seq != 1 || cfg.App.Kind != protocol.AppNone {
		t.Fatalf("first config %+v", cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestPairingCodeExpires(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.newClient(t)
	code := c.start()
	e.clk.Advance(PairCodeTTL - time.Second)
	wantStatus(t, c.do("GET", "/pair/"+c.id, nil), 202)
	e.clk.Advance(time.Second)
	wantError(t, c.do("GET", "/pair/"+c.id, nil), 410, "expired")
	if _, err := e.srv.Claim(code); err != ErrCodeExpired {
		t.Fatalf("claim of an expired code: %v", err)
	}
}

func TestPairingCodesAreUnique(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	seen := map[string]bool{}
	for range 50 {
		code := e.newClient(t).start()
		if seen[code] {
			t.Fatalf("code %s issued twice while both are open", code)
		}
		seen[code] = true
	}
	if _, err := e.srv.Claim("abcdef"); err != ErrUnknownCode {
		t.Fatalf("claim of a bad code: %v", err)
	}
}

func TestPairRequestChecks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.newClient(t)
	post := func(body []byte) *httptest.ResponseRecorder {
		return c.serve(httptest.NewRequest("POST", protocol.BasePath+"/pair", bytes.NewReader(body)))
	}
	wantError(t, post([]byte(`{"public_key":"nope"}`)), 400, "bad_request")
	wantError(t, post([]byte(`not json`)), 400, "bad_request")
	wantError(t, post(bytes.Repeat([]byte("x"), 70<<10)), 413, "too_large")
}

func TestPollNeedsThePairKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.newClient(t)
	c.start()
	wantError(t, c.doAs(c.id, genKey(t), "GET", "/pair/"+c.id, nil), 401, "signature")
	// A header naming another id than the path is refused.
	wantError(t, c.doAs("someone-else", c.key, "GET", "/pair/"+c.id, nil), 401, "signature")
	wantError(t, c.doAs("nope", c.key, "GET", "/pair/nope", nil), 401, "unknown_device")
}

func TestUnsignedAndBadlySignedRequests(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.newClient(t)
	devID := c.pair()

	unsigned := httptest.NewRequest("GET", protocol.BasePath+"/config", nil)
	wantError(t, c.serve(unsigned), 401, "signature")

	garbled := httptest.NewRequest("GET", protocol.BasePath+"/config", nil)
	garbled.Header.Set("Agent-Signature", "v2 id=x ts=1 sig=y")
	wantError(t, c.serve(garbled), 401, "signature")

	wantError(t, c.doAs(devID, genKey(t), "GET", "/config", nil), 401, "signature")
	wantError(t, c.doAs("ghost", c.key, "GET", "/config", nil), 401, "unknown_device")

	// A signature over one body does not cover another.
	req := httptest.NewRequest("POST", protocol.BasePath+"/heartbeat", strings.NewReader(`{"status":{}}`))
	req.Header.Set("Agent-Signature", protocol.SignRequest(c.key, devID, e.clk.Now().Unix(), "POST", protocol.BasePath+"/heartbeat", []byte(`{}`)))
	wantError(t, c.serve(req), 401, "signature")

	// Nor does it cover another path or method.
	req = httptest.NewRequest("GET", protocol.BasePath+"/config", nil)
	req.Header.Set("Agent-Signature", protocol.SignRequest(c.key, devID, e.clk.Now().Unix(), "GET", protocol.BasePath+"/release?platform=x", nil))
	wantError(t, c.serve(req), 401, "signature")
}

func TestClockWindow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.newClient(t)
	c.pair()
	for _, off := range []int64{300, -300} {
		c.offset = off
		wantStatus(t, c.do("GET", "/config", nil), 200)
	}
	for _, off := range []int64{301, -301, 86400} {
		c.offset = off
		rec := c.do("GET", "/config", nil)
		wantError(t, rec, 401, "clock")
		date, err := http.ParseTime(rec.Header().Get("Date"))
		if err != nil || !date.Equal(e.clk.Now()) {
			t.Fatalf("Date %q (%v), want %v", rec.Header().Get("Date"), err, e.clk.Now())
		}
	}
	// A bad signature wins over a bad clock: the clock error never confirms a guess.
	c.offset = 1000
	wantError(t, c.doAs(c.id, genKey(t), "GET", "/config", nil), 401, "signature")
}

func TestDateHeaderOnEveryReply(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.newClient(t)
	c.start()
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, httptest.NewRequest("GET", "/nowhere", nil))
	wantError(t, rec, 404, "not_found")
	if rec.Header().Get("Date") == "" {
		t.Fatal("no Date header on a 404")
	}
}

func TestConfigETagAndSeq(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.newClient(t)
	devID := c.pair()

	cfg1, rec := c.config()
	etag1 := rec.Header().Get("ETag")
	if etag1 == "" || cfg1.Seq != 1 {
		t.Fatalf("etag %q seq %d", etag1, cfg1.Seq)
	}

	// Unchanged: 304, with the ETag.
	req := httptest.NewRequest("GET", protocol.BasePath+"/config", nil)
	req.Header.Set("If-None-Match", etag1)
	req.Header.Set("Agent-Signature", protocol.SignRequest(c.key, devID, e.clk.Now().Unix(), "GET", protocol.BasePath+"/config", nil))
	rec = c.serve(req)
	wantStatus(t, rec, 304)
	if rec.Body.Len() != 0 || rec.Header().Get("ETag") != etag1 {
		t.Fatalf("304 body %q etag %q", rec.Body.String(), rec.Header().Get("ETag"))
	}

	vol := 30
	app := protocol.App{Kind: protocol.AppURL, URL: "https://cms.example.com/screen"}
	for want := int64(2); want <= 4; want++ {
		seq, err := e.srv.SetConfig(devID, app, protocol.Settings{HeartbeatS: 30, Volume: &vol})
		if err != nil || seq != want {
			t.Fatalf("SetConfig seq %d err %v, want %d", seq, err, want)
		}
	}
	cfg, rec := c.config()
	if cfg.Seq != 4 || cfg.App != app || cfg.Settings.HeartbeatS != 30 || *cfg.Settings.Volume != 30 {
		t.Fatalf("config %+v", cfg)
	}
	if rec.Header().Get("ETag") == etag1 {
		t.Fatal("etag did not change with the config")
	}
	// The old ETag now gets the new config.
	req = httptest.NewRequest("GET", protocol.BasePath+"/config", nil)
	req.Header.Set("If-None-Match", etag1+`, "other"`)
	req.Header.Set("Agent-Signature", protocol.SignRequest(c.key, devID, e.clk.Now().Unix(), "GET", protocol.BasePath+"/config", nil))
	wantStatus(t, c.serve(req), 200)

	// Setting the same values again still issues a higher seq.
	seq, _ := e.srv.SetConfig(devID, app, protocol.Settings{HeartbeatS: 30, Volume: &vol})
	if seq != 5 {
		t.Fatalf("seq %d", seq)
	}
	if _, err := e.srv.SetConfig("ghost", app, protocol.Settings{}); err != ErrUnknownDevice {
		t.Fatalf("SetConfig for an unknown device: %v", err)
	}
}

func TestConfigIsPerDevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, b := e.newClient(t), e.newClient(t)
	aID, bID := a.pair(), b.pair()
	if _, err := e.srv.SetConfig(aID, protocol.App{Kind: protocol.AppURL, URL: "http://a.example"}, protocol.Settings{}); err != nil {
		t.Fatal(err)
	}
	cfgA, _ := a.config()
	cfgB, _ := b.config()
	if cfgA.DeviceID != aID || cfgB.DeviceID != bID || cfgA.Seq != 2 || cfgB.Seq != 1 {
		t.Fatalf("a %+v b %+v", cfgA, cfgB)
	}
}

func TestHeartbeatDeliversCommandsOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.newClient(t)
	devID := c.pair()
	if got := c.heartbeat(); len(got.Commands) != 0 || got.ConfigETag == "" {
		t.Fatalf("empty heartbeat reply %+v", got)
	}
	_, rec := c.config()
	if got := c.heartbeat(); got.ConfigETag != rec.Header().Get("ETag") {
		t.Fatalf("config_etag %q, ETag %q", got.ConfigETag, rec.Header().Get("ETag"))
	}

	id1, err := e.srv.Queue(devID, protocol.Command{Action: protocol.ActionVolume, Args: json.RawMessage(`{"level":30}`)})
	if err != nil {
		t.Fatal(err)
	}
	id2, _ := e.srv.Queue(devID, protocol.Command{ID: "mine", Action: protocol.ActionReboot})
	if id2 != "mine" || id1 == id2 {
		t.Fatalf("ids %q %q", id1, id2)
	}
	if _, err := e.srv.Queue(devID, protocol.Command{ID: "mine", Action: "x"}); err == nil {
		t.Fatal("duplicate command id accepted")
	}
	got := c.heartbeat()
	if len(got.Commands) != 2 || got.Commands[0].ID != id1 || got.Commands[0].Action != "volume" ||
		string(got.Commands[0].Args) != `{"level":30}` || got.Commands[1].ID != "mine" {
		t.Fatalf("commands %+v", got.Commands)
	}
	if again := c.heartbeat(); len(again.Commands) != 0 {
		t.Fatalf("commands delivered twice: %+v", again.Commands)
	}
	if _, err := e.srv.Queue("ghost", protocol.Command{Action: "reboot"}); err != ErrUnknownDevice {
		t.Fatalf("Queue for an unknown device: %v", err)
	}
	if st := e.srv.Status(devID); st == nil || st.AgentVersion != "0.1.0" {
		t.Fatalf("status %+v", st)
	}
	wantError(t, c.do("POST", "/heartbeat", []byte("junk")), 400, "bad_request")
}

func TestCommandResults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c, other := e.newClient(t), e.newClient(t)
	devID := c.pair()
	other.pair()
	id, _ := e.srv.Queue(devID, protocol.Command{Action: "restart_app"})

	// Another device cannot answer it, an unknown id is 404.
	wantError(t, other.do("POST", "/commands/"+id+"/result", []byte(`{"ok":true}`)), 404, "not_found")
	wantError(t, c.do("POST", "/commands/nope/result", []byte(`{"ok":true}`)), 404, "not_found")
	wantError(t, c.do("POST", "/commands/"+id+"/result", []byte(`junk`)), 400, "bad_request")

	c.heartbeat()
	want := protocol.CommandResult{OK: false, Error: "unsupported", Detail: "nope"}
	wantStatus(t, c.do("POST", "/commands/"+id+"/result", jsonBody(t, want)), 204)
	if got := e.srv.Results(devID); len(got) != 1 || got[0] != want {
		t.Fatalf("results %+v", got)
	}
	// Once answered, it is no longer pending.
	wantError(t, c.do("POST", "/commands/"+id+"/result", []byte(`{"ok":true}`)), 404, "not_found")
	if got := e.srv.Results("ghost"); got != nil {
		t.Fatalf("results of an unknown device: %v", got)
	}
}

func TestAnsweredCommandIsNotDeliveredAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.newClient(t)
	devID := c.pair()
	id, _ := e.srv.Queue(devID, protocol.Command{Action: "reboot"})
	// A result may arrive before the command was ever delivered (an agent that fetched it elsewhere).
	wantStatus(t, c.do("POST", "/commands/"+id+"/result", []byte(`{"ok":true}`)), 204)
	if got := c.heartbeat(); len(got.Commands) != 0 {
		t.Fatalf("answered command delivered: %+v", got.Commands)
	}
}

func TestUploads(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c, other := e.newClient(t), e.newClient(t)
	devID := c.pair()
	other.pair()
	shot, _ := e.srv.Queue(devID, protocol.Command{Action: "screenshot"})
	logs, _ := e.srv.Queue(devID, protocol.Command{Action: "logs"})

	png := []byte("\x89PNG fake")
	wantStatus(t, c.do("PUT", "/screenshots/"+shot, png), 204)
	gz := []byte("\x1f\x8b fake")
	wantStatus(t, c.do("PUT", "/logs/"+logs, gz), 204)
	if got := e.srv.Upload(shot); !bytes.Equal(got, png) {
		t.Fatalf("screenshot %q", got)
	}
	if got := e.srv.Upload(logs); !bytes.Equal(got, gz) {
		t.Fatalf("logs %q", got)
	}
	if e.srv.Upload("nope") != nil {
		t.Fatal("upload for an unknown command")
	}
	wantError(t, other.do("PUT", "/screenshots/"+shot, png), 404, "not_found")
	wantError(t, c.do("PUT", "/screenshots/nope", png), 404, "not_found")

	// Limits: exactly the limit is accepted, one byte more is 413.
	wantStatus(t, c.do("PUT", "/logs/"+logs, make([]byte, protocol.MaxLogBytes)), 204)
	wantError(t, c.do("PUT", "/logs/"+logs, make([]byte, protocol.MaxLogBytes+1)), 413, "too_large")
	wantStatus(t, c.do("PUT", "/screenshots/"+shot, make([]byte, protocol.MaxScreenshotBytes)), 204)
	wantError(t, c.do("PUT", "/screenshots/"+shot, make([]byte, protocol.MaxScreenshotBytes+1)), 413, "too_large")
	// The stored bytes are the last accepted upload.
	if got := e.srv.Upload(shot); len(got) != protocol.MaxScreenshotBytes {
		t.Fatalf("stored %d bytes", len(got))
	}
	// An unsigned upload stores nothing.
	req := httptest.NewRequest("PUT", protocol.BasePath+"/logs/"+logs, strings.NewReader("evil"))
	wantError(t, c.serve(req), 401, "signature")
	if len(e.srv.Upload(logs)) != protocol.MaxLogBytes {
		t.Fatal("unsigned upload replaced the stored one")
	}
}

func TestRelease(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.newClient(t)
	c.pair()
	wantStatus(t, c.do("GET", "/release?platform=linux-amd64", nil), 204)
	wantError(t, c.do("GET", "/release", nil), 400, "bad_request")

	rel := protocol.Release{Version: "0.1.1", Platform: "linux-amd64", URL: "https://cdn.example.com/agent-0.1.1",
		SHA256: strings.Repeat("ab", 32), Size: 9123456}
	if err := e.srv.PublishRelease(rel); err != nil {
		t.Fatal(err)
	}
	rec := c.do("GET", "/release?platform=linux-amd64", nil)
	wantStatus(t, rec, 200)
	var got protocol.Release
	envl := decode[protocol.Envelope](t, rec)
	if err := protocol.OpenRelease(envl, []ed25519.PublicKey{e.releaseKey.Public().(ed25519.PublicKey)}, &got); err != nil || got != rel {
		t.Fatalf("release %+v err %v", got, err)
	}
	// It is not signed by the server key.
	if err := protocol.OpenRelease(envl, e.srv.ServerPublicKeys(), &got); err == nil {
		t.Fatal("release verifies with the server key")
	}
	wantStatus(t, c.do("GET", "/release?platform=linux-arm64", nil), 204)
	if err := e.srv.PublishRelease(protocol.Release{}); err == nil {
		t.Fatal("release without a platform accepted")
	}
}

func TestKeyRotation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.newClient(t)
	devID := c.pair()
	old := e.srv.ServerPublicKeys()

	k1, k2 := genKey(t), genKey(t)
	if err := e.srv.RotateKeys([]ed25519.PrivateKey{k1, k2}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.RotateKeys(nil); err == nil {
		t.Fatal("rotation to no keys accepted")
	}
	// The device still pins the old keys; the config it gets carries the new ones, signed by the old key.
	rec := c.do("GET", "/config", nil)
	wantStatus(t, rec, 200)
	var cfg protocol.Config
	if err := protocol.OpenConfig(decode[protocol.Envelope](t, rec), old, &cfg); err != nil {
		t.Fatalf("rotation config not signed by the old key: %v", err)
	}
	want := []string{protocol.EncodePublicKey(k1.Public().(ed25519.PublicKey)), protocol.EncodePublicKey(k2.Public().(ed25519.PublicKey))}
	if cfg.Seq != 2 || len(cfg.ServerKeys) != 2 || cfg.ServerKeys[0] != want[0] || cfg.ServerKeys[1] != want[1] {
		t.Fatalf("rotation config %+v", cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	// Having fetched it, the device is on the new keys: the next config is signed by the new first key.
	if _, err := e.srv.SetConfig(devID, protocol.App{Kind: protocol.AppNone}, protocol.Settings{}); err != nil {
		t.Fatal(err)
	}
	rec = c.do("GET", "/config", nil)
	var next protocol.Config
	if err := protocol.OpenConfig(decode[protocol.Envelope](t, rec), []ed25519.PublicKey{k1.Public().(ed25519.PublicKey)}, &next); err != nil || next.Seq != 3 {
		t.Fatalf("next config %+v err %v", next, err)
	}
	if len(next.ServerKeys) != 0 {
		t.Fatalf("keys repeated: %v", next.ServerKeys)
	}
	if err := protocol.OpenConfig(decode[protocol.Envelope](t, rec), old, &next); err == nil {
		t.Fatal("still signed with the old key")
	}
}

func TestKeyRotationBeforeDeviceFetches(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.newClient(t)
	devID := c.pair()
	old := e.srv.ServerPublicKeys()
	k1, k2 := genKey(t), genKey(t)
	e.srv.RotateKeys([]ed25519.PrivateKey{k1})
	// A second rotation before the device fetched anything: still reachable from the keys it pins.
	e.srv.RotateKeys([]ed25519.PrivateKey{k2})
	e.srv.SetConfig(devID, protocol.App{Kind: protocol.AppNone}, protocol.Settings{})
	var cfg protocol.Config
	if err := protocol.OpenConfig(decode[protocol.Envelope](t, c.do("GET", "/config", nil)), old, &cfg); err != nil {
		t.Fatalf("not signed by the key the device pins: %v", err)
	}
	if len(cfg.ServerKeys) != 1 || cfg.ServerKeys[0] != protocol.EncodePublicKey(k2.Public().(ed25519.PublicKey)) {
		t.Fatalf("keys %v", cfg.ServerKeys)
	}
}

func TestKeyRotationBetweenClaimAndPoll(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.newClient(t)
	code := c.start()
	devID, _ := e.srv.Claim(code)
	k1 := genKey(t)
	e.srv.RotateKeys([]ed25519.PrivateKey{k1})
	// The device learns the new keys at pairing, so its config must be signed by one of them.
	rec := c.do("GET", "/pair/"+c.id, nil)
	wantStatus(t, rec, 200)
	if got := decode[protocol.PairResult](t, rec); len(got.ServerKeys) != 1 || got.ServerKeys[0] != protocol.EncodePublicKey(k1.Public().(ed25519.PublicKey)) {
		t.Fatalf("pair result %+v", got)
	}
	c.id = devID
	var cfg protocol.Config
	if err := protocol.OpenConfig(decode[protocol.Envelope](t, c.do("GET", "/config", nil)), e.srv.ServerPublicKeys(), &cfg); err != nil {
		t.Fatalf("config not signed by a pinned key: %v", err)
	}
}

func TestRotationHook(t *testing.T) {
	t.Parallel()
	var got []ed25519.PrivateKey
	s := New(Options{OnRotate: func(k []ed25519.PrivateKey) { got = k }})
	k := genKey(t)
	if err := s.RotateKeys([]ed25519.PrivateKey{k}); err != nil || len(got) != 1 || !got[0].Equal(k) {
		t.Fatalf("hook got %v err %v", got, err)
	}
}

func TestGeneratedKeysAndDefaultClock(t *testing.T) {
	t.Parallel()
	s := New(Options{})
	if len(s.ServerPublicKeys()) != 1 || len(s.ReleasePublicKey()) != ed25519.PublicKeySize {
		t.Fatal("keys were not generated")
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "/admin/keys", nil))
	wantStatus(t, rec, 200)
}

func TestUnknownRoutesAndMethods(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.newClient(t)
	c.pair()
	wantError(t, c.do("DELETE", "/config", nil), 404, "not_found")
	wantError(t, c.do("GET", "/nothing", nil), 404, "not_found")
}

// admin drives the /admin routes.
func (e *env) admin(t *testing.T, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var r *bytes.Reader
	switch b := body.(type) {
	case nil:
		r = bytes.NewReader(nil)
	case []byte:
		r = bytes.NewReader(b)
	default:
		r = bytes.NewReader(jsonBody(t, b))
	}
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, httptest.NewRequest(method, path, r))
	return rec
}

func TestAdminFlow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.newClient(t)
	code := c.start()

	rec := e.admin(t, "GET", "/admin/pairs", nil)
	wantStatus(t, rec, 200)
	pairs := decode[[]map[string]any](t, rec)
	if len(pairs) != 1 || pairs[0]["code"] != code || pairs[0]["hostname"] != "lobby-1" {
		t.Fatalf("pairs %v", pairs)
	}

	wantError(t, e.admin(t, "POST", "/admin/claim", map[string]string{"code": "000000x"}), 404, "not_found")
	wantStatus(t, e.admin(t, "POST", "/admin/claim", []byte("junk")), 400)
	rec = e.admin(t, "POST", "/admin/claim", map[string]string{"code": code})
	wantStatus(t, rec, 200)
	devID := decode[map[string]string](t, rec)["device_id"]
	wantStatus(t, c.do("GET", "/pair/"+c.id, nil), 200)
	c.id = devID
	if pairs := decode[[]map[string]any](t, e.admin(t, "GET", "/admin/pairs", nil)); len(pairs) != 0 {
		t.Fatalf("claimed code still listed: %v", pairs)
	}

	// Config: valid is accepted, invalid refused with 400, unknown device 404.
	cfgBody := map[string]any{"app": map[string]any{"kind": "url", "url": "https://cms.example.com/x"}, "settings": map[string]any{"heartbeat_s": 20}}
	rec = e.admin(t, "PUT", "/admin/devices/"+devID+"/config", cfgBody)
	wantStatus(t, rec, 200)
	if got := decode[map[string]int64](t, rec)["seq"]; got != 2 {
		t.Fatalf("seq %d", got)
	}
	wantStatus(t, e.admin(t, "PUT", "/admin/devices/"+devID+"/config", map[string]any{"app": map[string]any{"kind": "bundle"}}), 400)
	wantStatus(t, e.admin(t, "PUT", "/admin/devices/"+devID+"/config", map[string]any{"app": map[string]any{"kind": "none"}, "settings": map[string]any{"heartbeat_s": 5}}), 400)
	wantStatus(t, e.admin(t, "PUT", "/admin/devices/ghost/config", cfgBody), 404)
	cfg, _ := c.config()
	if cfg.Seq != 2 || cfg.App.URL != "https://cms.example.com/x" || cfg.Settings.HeartbeatS != 20 {
		t.Fatalf("config %+v", cfg)
	}

	// Commands, results and uploads.
	rec = e.admin(t, "POST", "/admin/devices/"+devID+"/commands", map[string]any{"action": "screenshot"})
	wantStatus(t, rec, 200)
	cmdID := decode[map[string]string](t, rec)["id"]
	wantStatus(t, e.admin(t, "POST", "/admin/devices/"+devID+"/commands", map[string]any{}), 400)
	wantStatus(t, e.admin(t, "POST", "/admin/devices/ghost/commands", map[string]any{"action": "reboot"}), 404)
	if got := c.heartbeat(); len(got.Commands) != 1 || got.Commands[0].ID != cmdID {
		t.Fatalf("commands %+v", got.Commands)
	}
	wantStatus(t, c.do("PUT", "/screenshots/"+cmdID, []byte("png-bytes")), 204)
	wantStatus(t, c.do("POST", "/commands/"+cmdID+"/result", []byte(`{"ok":true,"detail":"done"}`)), 204)
	rec = e.admin(t, "GET", "/admin/uploads/"+cmdID, nil)
	wantStatus(t, rec, 200)
	if rec.Body.String() != "png-bytes" {
		t.Fatalf("upload %q", rec.Body.String())
	}
	wantStatus(t, e.admin(t, "GET", "/admin/uploads/nope", nil), 404)
	rec = e.admin(t, "GET", "/admin/devices/"+devID+"/results", nil)
	if got := decode[[]protocol.CommandResult](t, rec); len(got) != 1 || !got[0].OK || got[0].Detail != "done" {
		t.Fatalf("results %+v", got)
	}
	wantStatus(t, e.admin(t, "GET", "/admin/devices/ghost/results", nil), 404)

	rec = e.admin(t, "GET", "/admin/devices", nil)
	devs := decode[[]map[string]any](t, rec)
	if len(devs) != 1 || devs[0]["device_id"] != devID || devs[0]["status"] == nil {
		t.Fatalf("devices %v", devs)
	}
}

func TestAdminReleaseAndRotate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.newClient(t)
	c.pair()

	rel := protocol.Release{Version: "0.2.0", Platform: "linux-amd64", URL: "https://cdn.example.com/a", SHA256: strings.Repeat("0", 64), Size: 10}
	wantStatus(t, e.admin(t, "PUT", "/admin/release", rel), 204)
	wantStatus(t, c.do("GET", "/release?platform=linux-amd64", nil), 200)
	rel.URL = "http://insecure.example.com/a"
	wantStatus(t, e.admin(t, "PUT", "/admin/release", rel), 400)

	rec := e.admin(t, "GET", "/admin/keys", nil)
	keys := decode[map[string]any](t, rec)
	if keys["release_key"] != protocol.EncodePublicKey(e.releaseKey.Public().(ed25519.PublicKey)) {
		t.Fatalf("keys %v", keys)
	}

	rec = e.admin(t, "POST", "/admin/rotate", nil)
	wantStatus(t, rec, 200)
	if got := decode[map[string][]string](t, rec)["server_keys"]; len(got) != 1 || got[0] == protocol.EncodePublicKey(e.serverKey.Public().(ed25519.PublicKey)) {
		t.Fatalf("rotate %v", got)
	}
	wantStatus(t, e.admin(t, "POST", "/admin/rotate", map[string]int{"count": 9}), 400)
	rec = e.admin(t, "POST", "/admin/rotate", map[string]int{"count": 3})
	wantStatus(t, rec, 200)
	if got := decode[map[string][]string](t, rec)["server_keys"]; len(got) != 3 {
		t.Fatalf("rotate %v", got)
	}
}

func TestRemoveAnswersConfigWithSignedRemoval(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.newClient(t)
	devID := c.pair()
	if _, err := e.srv.SetConfig(devID, protocol.App{Kind: protocol.AppNone}, protocol.Settings{}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Remove("ghost"); err != ErrUnknownDevice {
		t.Fatalf("Remove(ghost) = %v", err)
	}
	if err := e.srv.Remove(devID); err != nil {
		t.Fatal(err)
	}
	rec := c.do("GET", "/config", nil)
	wantStatus(t, rec, 410)
	id, err := protocol.OpenRemoval(decode[protocol.Envelope](t, rec), e.srv.ServerPublicKeys())
	if err != nil || id != devID {
		t.Fatalf("removal id %q err %v", id, err)
	}
	// The device is still known, so its other requests verify.
	wantStatus(t, c.do("GET", "/release?platform=linux-amd64", nil), 204)
}
