// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"withmestra.com/agent/appbundle"
	"withmestra.com/agent/cache"
	"withmestra.com/agent/client"
	"withmestra.com/agent/device"
	"withmestra.com/agent/devicekey"
	"withmestra.com/agent/fakeserver"
	"withmestra.com/agent/localapi"
	"withmestra.com/agent/panelctl"
	"withmestra.com/agent/protocol"
	"withmestra.com/agent/state"
	"withmestra.com/agent/store"
	"withmestra.com/panels"
	"withmestra.com/panels/fakepanel"
	"withmestra.com/panels/profile"
)

// recOps is a device.Fake that notes when the display was switched.
type recOps struct {
	*device.Fake
	clock  *fakeClock
	powers []powerCall
}

type powerCall struct {
	on bool
	at time.Time
}

func (o *recOps) SetDisplayPower(ctx context.Context, on bool) error {
	o.powers = append(o.powers, powerCall{on, o.clock.Now()})
	return o.Fake.SetDisplayPower(ctx, on)
}

type fakeKiosk struct {
	mu        sync.Mutex
	shows     []string
	restarts  int
	stops     int
	resets    int
	dead      bool // Alive reports false
	onRestart func()
	showErr   error
}

func (k *fakeKiosk) Show(_ context.Context, url string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.showErr != nil {
		return k.showErr
	}
	k.shows = append(k.shows, url)
	return nil
}
func (k *fakeKiosk) Restart(context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.restarts++
	if k.onRestart != nil {
		k.onRestart()
	}
	return nil
}
func (k *fakeKiosk) Alive(context.Context) (bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return !k.dead, nil
}
func (k *fakeKiosk) Stop(context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.stops++
	return nil
}
func (k *fakeKiosk) ResetProfile(context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.resets++
	return nil
}
func (k *fakeKiosk) last() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.shows) == 0 {
		return ""
	}
	return k.shows[len(k.shows)-1]
}
func (k *fakeKiosk) count() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.shows)
}

// bundleHost serves two zipped apps over TLS.
type bundleHost struct {
	ts      *httptest.Server
	fail    atomic.Bool
	apps    map[string]protocol.App // "a" and "b", "slow" (a, but its download stalls) and "bad" (a hash that does not match)
	started chan struct{}           // a download of slow.zip began
	aborted chan struct{}           // a download of slow.zip was cut off by the client
	release chan struct{}           // closed to let slow.zip finish
	once    sync.Once
	hits    sync.Map // file name -> *atomic.Int32
}

func (h *bundleHost) hit(name string) int32 {
	c, _ := h.hits.LoadOrStore(name, new(atomic.Int32))
	return c.(*atomic.Int32).Add(1)
}

func (h *bundleHost) count(name string) int32 {
	c, _ := h.hits.LoadOrStore(name, new(atomic.Int32))
	return c.(*atomic.Int32).Load()
}

func (h *bundleHost) letGo() { h.once.Do(func() { close(h.release) }) }

func zipBytes(t *testing.T, body string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("index.html")
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte(body))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newBundleHost(t *testing.T) *bundleHost {
	t.Helper()
	h := &bundleHost{apps: map[string]protocol.App{}, started: make(chan struct{}, 1), aborted: make(chan struct{}, 1), release: make(chan struct{})}
	files := map[string][]byte{}
	h.ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.fail.Load() {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/")
		h.hit(name)
		if name == "slow.zip" {
			z := files["a.zip"]
			w.Header().Set("Content-Length", fmt.Sprint(len(z)))
			w.Write(z[:len(z)/2])
			w.(http.Flusher).Flush()
			select {
			case h.started <- struct{}{}:
			default:
			}
			select {
			case <-h.release:
			case <-r.Context().Done():
				select {
				case h.aborted <- struct{}{}:
				default:
				}
				return
			}
			w.Write(z[len(z)/2:])
			return
		}
		z, ok := files[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		http.ServeContent(w, r, "app.zip", time.Time{}, bytes.NewReader(z))
	}))
	t.Cleanup(h.ts.Close)
	t.Cleanup(h.letGo) // runs before the server is closed
	for _, name := range []string{"a", "b", "c"} {
		z := zipBytes(t, "<html>app "+name+"</html>")
		files[name+".zip"] = z
		sum := sha256.Sum256(z)
		h.apps[name] = protocol.App{Kind: protocol.AppBundle, URL: h.ts.URL + "/" + name + ".zip",
			SHA256: hex.EncodeToString(sum[:]), Size: int64(len(z)), Version: "v-" + name}
	}
	slow, bad := h.apps["a"], h.apps["a"]
	slow.URL = h.ts.URL + "/slow.zip"
	bad.URL = h.ts.URL + "/bad.zip"
	files["bad.zip"] = files["b.zip"]
	h.apps["slow"], h.apps["bad"] = slow, bad
	return h
}

// loopRig is a paired device whose agent talks to a fake server on a fake clock.
type loopRig struct {
	t      *testing.T
	clock  *fakeClock
	srv    *fakeserver.Server
	dir    *state.Dir
	key    ed25519.PrivateKey
	id     string
	url    string
	dev    *recOps
	kiosk  *fakeKiosk
	panel  *panelctl.Control
	fp     *fakepanel.Panel
	host   *bundleHost
	sleeps []time.Duration

	waitInstall bool // a sleep waits for a running install, as a woken sleep would

	configStatus atomic.Int32           // when set, GET /config is answered with this status
	down         atomic.Bool            // every request is answered 503
	unknown      atomic.Bool            // every request is answered 401 unknown_device
	failResults  atomic.Bool            // posting a command result is answered 503
	override     atomic.Pointer[string] // the heartbeat reply's commands and config_etag, sealed by the rig
	serverKey    ed25519.PrivateKey
	// How the rig seals an override, to forge one: another key, another device id, another request's ts.
	replyKey     atomic.Pointer[ed25519.PrivateKey]
	replyDevice  atomic.Pointer[string]
	replyTSShift atomic.Int64
	beatStatus   atomic.Int32 // when set, POST /heartbeat is answered with this status and an error code for it
	beats        atomic.Int32
	posts        atomic.Int32
	bodies       sync.Map // command id -> result body
}

func newLoopRig(t *testing.T) *loopRig {
	t.Helper()
	r := &loopRig{t: t, waitInstall: true, clock: &fakeClock{t: epoch}, kiosk: &fakeKiosk{}, host: newBundleHost(t)}
	_, r.serverKey, _ = ed25519.GenerateKey(nil)
	r.srv = fakeserver.New(fakeserver.Options{Now: r.clock.Now, ServerKey: r.serverKey})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case r.down.Load():
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		case r.unknown.Load():
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"error":"unknown_device"}`)
			return
		}
		if st := r.configStatus.Load(); st != 0 && req.URL.Path == protocol.BasePath+"/config" {
			w.WriteHeader(int(st))
			return
		}
		switch {
		case req.URL.Path == protocol.BasePath+"/heartbeat":
			r.beats.Add(1)
			if st := r.beatStatus.Load(); st != 0 {
				code := map[int32]string{400: "bad_request", 401: "signature"}[st]
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(int(st))
				fmt.Fprintf(w, `{"error":%q}`, code)
				return
			}
			if o := r.override.Load(); o != nil {
				var reply protocol.HeartbeatReply
				if err := json.Unmarshal([]byte(*o), &reply); err != nil {
					t.Errorf("override: %v", err)
				}
				reply.DeviceID = r.id
				if d := r.replyDevice.Load(); d != nil {
					reply.DeviceID = *d
				}
				reply.TS, _ = protocol.HeaderTS(req.Header.Get("Agent-Signature"))
				reply.TS += r.replyTSShift.Load()
				key := r.serverKey
				if k := r.replyKey.Load(); k != nil {
					key = *k
				}
				env, err := protocol.SealCommands(key, reply)
				if err != nil {
					t.Errorf("seal: %v", err)
				}
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(env)
				return
			}
		case strings.HasSuffix(req.URL.Path, "/result"):
			if r.failResults.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			r.posts.Add(1)
			b, _ := io.ReadAll(req.Body)
			id := strings.TrimSuffix(strings.TrimPrefix(req.URL.Path, protocol.BasePath+"/commands/"), "/result")
			r.bodies.Store(id, string(b))
			req.Body = io.NopCloser(bytes.NewReader(b))
		}
		r.srv.ServeHTTP(w, req)
	}))
	t.Cleanup(ts.Close)
	r.url = ts.URL
	var err error
	if r.dir, err = state.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if r.key, err = devicekey.LoadOrCreate(r.dir); err != nil {
		t.Fatal(err)
	}
	var code string
	sleep := func(context.Context, time.Duration) error { _, err := r.srv.Claim(code); return err }
	if err := Pair(context.Background(), client.New(ts.URL, r.key, "", r.clock.Now), func(c string) { code = c }, r.dir, sleep); err != nil {
		t.Fatal(err)
	}
	p, _, _ := LoadPairing(r.dir)
	r.id = p.DeviceID

	r.dev = &recOps{Fake: device.NewFake(), clock: r.clock}
	r.fp = &fakepanel.Panel{Model: "samsung-mdc", SetID: 0, Power: true, Input: "hdmi1", Brightness: 40}
	return r
}

// newAgent makes an agent over the rig's state, with a fresh local server and panel controller.
func (r *loopRig) newAgent(mod ...func(*Options)) *Agent {
	r.t.Helper()
	bundles, err := appbundle.NewStore(r.dir, r.host.ts.Client())
	if err != nil {
		r.t.Fatal(err)
	}
	r.panel = panelctl.NewIdle()
	r.panel.SetOpener(func(_ context.Context, cfg panels.Config, sleep panels.Sleeper, _ ...panels.Option) (panels.Driver, io.Closer, error) {
		return panels.NewProfileDriver(r.fp.Port(), cfg.Profile, cfg.SetID, sleep), io.NopCloser(nil), nil
	}, func(context.Context, time.Duration) error { return nil })
	local := localapi.New(localapi.Options{Bundle: bundles, Ops: r.dev, Panel: r.panel, Now: r.clock.Now})
	o := Options{
		Client:     client.New(r.url, r.key, r.id, r.clock.Now),
		State:      r.dir,
		Bundles:    bundles,
		Local:      local,
		Ops:        r.dev,
		Kiosk:      r.kiosk,
		Panel:      r.panel,
		Now:        r.clock.Now,
		DiskFreeMB: func() (int64, error) { return 4321, nil },
		BootTime:   func() (int64, error) { return epoch.Add(-time.Hour).Unix(), nil },
		// The watchdog stays out of the way of tests about other things: its checks are due far apart.
		WatchEvery: 1000 * time.Hour,
	}
	for _, m := range mod {
		m(&o)
	}
	a, err := New(o)
	if err != nil {
		r.t.Fatal(err)
	}
	return a
}

// run runs the agent for that many sleeps; hook, if set, runs at the end of each round (n counts from 1) before
// the clock moves on. Every sleep advances the fake clock by exactly its length.
func (r *loopRig) run(a *Agent, sleeps int, hook func(n int)) error {
	r.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := 0
	a.o.Sleep = func(ctx context.Context, d time.Duration) error {
		if r.waitInstall {
			// What a real sleep does when an install finishes: it is woken, and the app is shown.
			a.appMu.Lock()
			j := a.inst
			a.appMu.Unlock()
			if j != nil {
				<-j.finished
				a.applyApp(a.runCtx) // not ctx: the install's own wake-up has ended that one
			}
		}
		n++
		r.sleeps = append(r.sleeps, d)
		if hook != nil {
			hook(n)
		}
		r.clock.Add(d)
		if n >= sleeps {
			cancel()
			return ctx.Err()
		}
		return nil
	}
	return a.Run(ctx)
}

func (r *loopRig) set(app protocol.App, s protocol.Settings) {
	r.t.Helper()
	if _, err := r.srv.SetConfig(r.id, app, s); err != nil {
		r.t.Fatal(err)
	}
}

func (r *loopRig) status() *protocol.Status {
	r.t.Helper()
	st := r.srv.Status(r.id)
	if st == nil {
		r.t.Fatal("the server has no status")
	}
	return st
}

func (r *loopRig) queue(action string, args string) string {
	r.t.Helper()
	c := protocol.Command{Action: action}
	if args != "" {
		c.Args = []byte(args)
	}
	id, err := r.srv.Queue(r.id, c)
	if err != nil {
		r.t.Fatal(err)
	}
	return id
}

func (r *loopRig) results() []protocol.CommandResult { return r.srv.Results(r.id) }

func expectCanceled(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want context.Canceled", err)
	}
}

func TestHeartbeatFollowsTheConfiguredInterval(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	r.set(protocol.App{Kind: protocol.AppNone}, protocol.Settings{HeartbeatS: 30})
	expectCanceled(t, r.run(r.newAgent(), 5, nil))
	if got := r.beats.Load(); got != 5 {
		t.Fatalf("%d heartbeats in 5 rounds", got)
	}
	for i, d := range r.sleeps {
		if d != 30*time.Second {
			t.Errorf("sleep %d = %v, want 30s", i, d)
		}
	}
	st := r.status()
	if st.AgentVersion != Version || st.DiskFreeMB != 4321 || st.BootTime != epoch.Add(-time.Hour).Unix() ||
		st.Update.State != "off" || !st.App.Running || st.App.Kind != protocol.AppNone || st.Panel != nil {
		t.Fatalf("status = %+v", st)
	}
}

func TestDefaultIntervalIsSixtySeconds(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	expectCanceled(t, r.run(r.newAgent(), 2, nil))
	if r.sleeps[0] != time.Minute {
		t.Fatalf("sleep = %v", r.sleeps[0])
	}
}

func TestEachCommandDoesItsJobAndReportsIt(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	// The panel is configured first so the panel commands have somewhere to go.
	r.set(protocol.App{Kind: protocol.AppNone}, protocol.Settings{Panel: &protocol.PanelSettings{
		ProfileID: "samsung-mdc", Transport: "lan", Host: "192.168.1.20:1515"}})
	a := r.newAgent()
	expectCanceled(t, r.run(a, 1, nil)) // one round to fetch the config
	r.sleeps = nil

	ids := map[string]string{
		"reboot":       r.queue("reboot", ""),
		"restart_app":  r.queue("restart_app", ""),
		"refetch":      r.queue("refetch", ""),
		"screenshot":   r.queue("screenshot", ""),
		"logs":         r.queue("logs", ""),
		"volume":       r.queue("volume", `{"level":33}`),
		"volume bad":   r.queue("volume", `{"level":300}`),
		"volume none":  r.queue("volume", `{}`),
		"display off":  r.queue("display_power", `{"on":false}`),
		"display none": r.queue("display_power", ``),
		"panel off":    r.queue("panel", `{"command":"powerOff"}`),
		"panel input":  r.queue("panel", `{"command":"input","value":`+fmt.Sprint(inputCode("hdmi2"))+`}`),
		"panel bright": r.queue("panel", `{"command":"brightness","value":55}`),
		"panel bad":    r.queue("panel", `{"command":"selfDestruct"}`),
		"panel no cmd": r.queue("panel", `{}`),
		"unknown":      r.queue("make_coffee", ""),
	}
	expectCanceled(t, r.run(a, 1, nil))

	want := map[string]struct {
		ok   bool
		code string
	}{
		"reboot": {true, ""}, "restart_app": {true, ""}, "refetch": {true, ""}, "screenshot": {true, ""},
		"logs": {true, ""}, "volume": {true, ""}, "volume bad": {false, "bad_args"}, "volume none": {false, "bad_args"},
		"display off": {true, ""}, "display none": {false, "bad_args"}, "panel off": {true, ""},
		"panel input": {true, ""}, "panel bright": {true, ""}, "panel bad": {false, "unsupported"},
		"panel no cmd": {false, "bad_args"}, "unknown": {false, "unsupported"},
	}
	got := r.results()
	if len(got) != len(want) {
		t.Fatalf("%d results, want %d: %+v", len(got), len(want), got)
	}
	// Results arrive in the order of the commands.
	order := []string{"reboot", "restart_app", "refetch", "screenshot", "logs", "volume", "volume bad", "volume none",
		"display off", "display none", "panel off", "panel input", "panel bright", "panel bad", "panel no cmd", "unknown"}
	for i, name := range order {
		w := want[name]
		if got[i].OK != w.ok || got[i].Error != w.code {
			t.Errorf("%s: result %+v, want ok=%v error=%q", name, got[i], w.ok, w.code)
		}
	}
	if !strings.Contains(got[len(got)-1].Detail, "make_coffee") {
		t.Errorf("unknown action detail = %q", got[len(got)-1].Detail)
	}

	if r.dev.Rebooted != 1 {
		t.Errorf("rebooted %d times", r.dev.Rebooted)
	}
	if r.kiosk.restarts != 1 {
		t.Errorf("kiosk restarted %d times", r.kiosk.restarts)
	}
	if !bytes.Equal(r.srv.Upload(ids["screenshot"]), r.dev.Screen) {
		t.Errorf("screenshot upload = %q", r.srv.Upload(ids["screenshot"]))
	}
	zr, err := gzip.NewReader(bytes.NewReader(r.srv.Upload(ids["logs"])))
	if err != nil {
		t.Fatalf("logs upload is not gzip: %v", err)
	}
	logText, _ := io.ReadAll(zr)
	if !strings.Contains(string(logText), "agent started") {
		t.Errorf("uploaded log = %q", logText)
	}
	if r.dev.VolumeNow != 33 {
		t.Errorf("volume = %d", r.dev.VolumeNow)
	}
	if r.dev.PowerOn {
		t.Error("display still on")
	}
	on, in, br, _, _ := r.fp.State()
	if on || in != "hdmi2" || br != 55 {
		t.Errorf("panel power=%v input=%q brightness=%d", on, in, br)
	}
	// The restart is counted in the status of the next heartbeat.
	expectCanceled(t, r.run(a, 1, nil))
	if got := r.status().App.Restarts1h; got != 1 {
		t.Errorf("restarts_1h = %d", got)
	}
}

func inputCode(name string) int {
	p, _ := profile.Builtin("samsung-mdc")
	return p.Inputs[name]
}

func TestPanelCommandWithoutAPanel(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	r.queue("panel", `{"command":"powerOn"}`)
	expectCanceled(t, r.run(r.newAgent(), 1, nil))
	if got := r.results(); len(got) != 1 || got[0].OK || got[0].Error != "no_panel" {
		t.Fatalf("results = %+v", got)
	}
}

func TestPanelStateIsReported(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	r.set(protocol.App{Kind: protocol.AppNone}, protocol.Settings{Panel: &protocol.PanelSettings{
		ProfileID: "samsung-mdc", Transport: "lan", Host: "192.168.1.20:1515"}})
	a := r.newAgent()
	expectCanceled(t, r.run(a, 3, nil))
	st := r.status()
	if st.Panel == nil || st.Panel.Power != "on" || st.Panel.Input != "hdmi1" || !st.Panel.OK {
		t.Fatalf("panel status = %+v", st.Panel)
	}
	// Taking the panel out of the config takes it out of the status.
	r.set(protocol.App{Kind: protocol.AppNone}, protocol.Settings{})
	expectCanceled(t, r.run(a, 3, nil))
	if r.status().Panel != nil {
		t.Fatalf("panel still reported: %+v", r.status().Panel)
	}
}

func TestUnreachablePanelIsReportedNotOK(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	r.fp.Faults.Silent = true
	r.set(protocol.App{Kind: protocol.AppNone}, protocol.Settings{Panel: &protocol.PanelSettings{
		ProfileID: "samsung-mdc", Transport: "lan", Host: "192.168.1.20:1515"}})
	expectCanceled(t, r.run(r.newAgent(), 3, nil))
	if st := r.status(); st.Panel == nil || st.Panel.OK || st.Panel.Power != "unknown" {
		t.Fatalf("panel status = %+v", st.Panel)
	}
}

func TestConfigChangeSwitchesTheApp(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	urlApp := protocol.App{Kind: protocol.AppURL, URL: "https://cms.example.com/screen?x=1"}
	a := r.newAgent()
	var shownAt []int
	expectCanceled(t, r.run(a, 6, func(n int) {
		shownAt = append(shownAt, r.kiosk.count())
		switch n {
		case 1:
			r.set(urlApp, protocol.Settings{})
		case 2:
			r.set(r.host.apps["a"], protocol.Settings{})
		case 3:
			r.set(protocol.App{Kind: protocol.AppNone}, protocol.Settings{})
		}
	}))
	shows := r.kiosk.shows
	if len(shows) != 4 {
		t.Fatalf("kiosk shown %d times: %q", len(shows), shows)
	}
	if shows[0] != IdleURL() || shows[3] != IdleURL() {
		t.Errorf("idle page not shown for kind none: %q", shows)
	}
	if !strings.HasPrefix(shows[1], "https://cms.example.com/screen?x=1#mestra-agent=") {
		t.Errorf("url app shown as %q", shows[1])
	}
	if !strings.HasPrefix(shows[2], "http://127.0.0.1:") || !strings.Contains(shows[2], "/app/index.html?v=") {
		t.Errorf("bundle app shown as %q", shows[2])
	}
	if got := a.CurrentApp().Kind; got != protocol.AppNone {
		t.Errorf("CurrentApp = %q", got)
	}
	// A bundle's status carries its version.
	r.set(r.host.apps["a"], protocol.Settings{})
	expectCanceled(t, r.run(r.newAgent(), 2, nil))
	if st := r.status(); st.App.Kind != protocol.AppBundle || st.App.Version != "v-a" {
		t.Errorf("app status = %+v", st.App)
	}
}

func TestFailedInstallKeepsTheOldAppAndRetries(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	urlApp := protocol.App{Kind: protocol.AppURL, URL: "https://cms.example.com/screen"}
	r.set(urlApp, protocol.Settings{})
	a := r.newAgent()
	expectCanceled(t, r.run(a, 2, nil))
	before := r.kiosk.count()

	r.host.fail.Store(true)
	r.set(r.host.apps["a"], protocol.Settings{})
	expectCanceled(t, r.run(a, 3, nil))
	if r.kiosk.count() != before {
		t.Fatalf("the screen changed while the download failed: %q", r.kiosk.shows)
	}
	if st := r.status(); !strings.Contains(st.LastError, "app v-a") || st.App.Kind != protocol.AppURL {
		t.Fatalf("status after a failed install = %+v", st)
	}

	r.host.fail.Store(false)
	expectCanceled(t, r.run(a, 8, nil)) // long enough to outwait the backoff
	if !strings.Contains(r.kiosk.last(), "/app/index.html") {
		t.Fatalf("the bundle was not shown after the download recovered: %q", r.kiosk.shows)
	}
	if st := r.status(); st.LastError != "" || st.App.Kind != protocol.AppBundle {
		t.Fatalf("status after recovery = %+v", st)
	}
}

func goodMarked(t *testing.T, r *loopRig, app protocol.App) bool {
	t.Helper()
	var m struct {
		Good *struct {
			SHA256 string `json:"sha256"`
		} `json:"good"`
	}
	if _, err := r.dir.ReadJSON("apps/current.json", &m); err != nil {
		t.Fatal(err)
	}
	return m.Good != nil && m.Good.SHA256 == app.SHA256
}

func TestBundleBecomesGoodOnlyAfterStayingUp(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	app := r.host.apps["a"]
	r.set(app, protocol.Settings{HeartbeatS: 30})
	a := r.newAgent(func(o *Options) { o.WatchEvery = 30 * time.Second })
	// Round 1 shows the app and the first check finds it running; it is good 10 minutes later, not before.
	expectCanceled(t, r.run(a, 19, func(n int) {
		if goodMarked(t, r, app) {
			t.Errorf("marked good after %d rounds", n)
		}
	}))
	expectCanceled(t, r.run(a, 3, nil))
	if !goodMarked(t, r, app) {
		t.Fatal("not marked good after staying up")
	}

	// A bundle whose browser keeps dying is never marked good.
	r2 := newLoopRig(t)
	r2.kiosk.dead = true
	r2.set(r2.host.apps["b"], protocol.Settings{HeartbeatS: 30})
	expectCanceled(t, r2.run(r2.newAgent(func(o *Options) { o.WatchEvery = 30 * time.Second }), 30, nil))
	if goodMarked(t, r2, r2.host.apps["b"]) {
		t.Fatal("marked good while the app was dead")
	}
	if r2.status().App.Running {
		t.Fatal("status says running")
	}
	if r2.kiosk.restarts == 0 || r2.status().App.Restarts1h == 0 {
		t.Fatalf("the watchdog did not restart the dead app: %d restarts, status %d", r2.kiosk.restarts, r2.status().App.Restarts1h)
	}
}

func TestRollbackShowsTheLastGoodBundle(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	r.set(r.host.apps["a"], protocol.Settings{})
	a := r.newAgent()
	expectCanceled(t, r.run(a, 4, nil))
	if err := a.o.Bundles.MarkGood(r.host.apps["a"].SHA256); err != nil {
		t.Fatal(err)
	}
	r.kiosk.dead = true // the new bundle never stays up, so it is never marked good
	r.set(r.host.apps["b"], protocol.Settings{})
	expectCanceled(t, r.run(a, 2, nil))
	if _, v := a.o.Bundles.Current(); v != "v-b" {
		t.Fatalf("current bundle = %q", v)
	}
	n := r.kiosk.count()
	ok, err := a.Rollback(context.Background())
	if err != nil || !ok {
		t.Fatalf("Rollback = %v, %v", ok, err)
	}
	if _, v := a.o.Bundles.Current(); v != "v-a" || r.kiosk.count() != n+1 || !strings.Contains(r.kiosk.last(), "/app/index.html?v=") {
		t.Fatalf("after rollback: current %q, shown %q", v, r.kiosk.shows)
	}
	// The config still names the bundle that was rolled back; the agent does not install it again, and the
	// status says which version is really on screen.
	expectCanceled(t, r.run(a, 3, nil))
	if _, v := a.o.Bundles.Current(); v != "v-a" {
		t.Fatalf("the rolled back bundle was installed again: %q", v)
	}
	if st := r.status(); st.App.Kind != protocol.AppBundle || st.App.Version != "v-a" {
		t.Fatalf("status after rollback = %+v", st.App)
	}

	// The agent restarts (a reboot, a crash, an update) with the config still naming the bad bundle. It shows
	// the last good one and does not download the bad one again.
	fetched := r.host.count("b.zip")
	shows := r.kiosk.count()
	b := r.newAgent()
	expectCanceled(t, r.run(b, 4, nil))
	if _, v := b.o.Bundles.Current(); v != "v-a" {
		t.Fatalf("after a restart the rolled back bundle was installed again: %q", v)
	}
	if got := r.host.count("b.zip"); got != fetched {
		t.Fatalf("the rolled back bundle was downloaded again after a restart (%d times)", got-fetched)
	}
	if r.kiosk.count() != shows+1 || !strings.Contains(r.kiosk.last(), "?v="+r.host.apps["a"].SHA256[:12]) {
		t.Fatalf("after a restart the screen shows %q", r.kiosk.last())
	}
	if !strings.Contains(b.LastError(), "rolled back") {
		t.Fatalf("last_error = %q", b.LastError())
	}

	// A config naming a different bundle is installed, and clears the record.
	r.kiosk.dead = false
	r.set(r.host.apps["c"], protocol.Settings{})
	expectCanceled(t, r.run(b, 4, nil))
	if _, v := b.o.Bundles.Current(); v != "v-c" {
		t.Fatalf("a different bundle after the rollback was not installed: %q", v)
	}
	if b.o.Bundles.RolledBack() != "" {
		t.Fatal("the rolled-back record outlived a different bundle")
	}
}

// Rollback is called by the watchdog while the loop runs; this runs it alongside the loop's own work.
func TestRollbackWhileTheLoopRuns(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	r.set(r.host.apps["a"], protocol.Settings{})
	a := r.newAgent()
	expectCanceled(t, r.run(a, 4, nil))
	if err := a.o.Bundles.MarkGood(r.host.apps["a"].SHA256); err != nil {
		t.Fatal(err)
	}
	r.kiosk.dead = true
	r.set(r.host.apps["b"], protocol.Settings{})
	done := make(chan struct{})
	var ok bool
	var rerr error
	expectCanceled(t, r.run(a, 6, func(n int) {
		switch n {
		case 1:
			go func() {
				defer close(done)
				ok, rerr = a.Rollback(context.Background())
			}()
		case 3:
			<-done
		}
	}))
	if rerr != nil || !ok {
		t.Fatalf("Rollback = %v, %v", ok, rerr)
	}
	if _, v := a.o.Bundles.Current(); v != "v-a" {
		t.Fatalf("current bundle = %q", v)
	}
}

func TestStartsFromTheStoredConfigWithoutANetwork(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	vol := 30
	r.set(r.host.apps["a"], protocol.Settings{Volume: &vol})
	expectCanceled(t, r.run(r.newAgent(), 2, nil))

	// The device restarts with the server unreachable.
	r.down.Store(true)
	r.dev.VolumeNow = 5
	r.kiosk.shows = nil
	expectCanceled(t, r.run(r.newAgent(), 3, nil))
	if len(r.kiosk.shows) != 1 || !strings.Contains(r.kiosk.shows[0], "/app/index.html?v=") {
		t.Fatalf("shown %q", r.kiosk.shows)
	}
	if r.dev.VolumeNow != 30 {
		t.Fatalf("volume = %d, want the stored 30", r.dev.VolumeNow)
	}
}

func TestVolumeIsAppliedOncePerChange(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	v1, v2 := 30, 60
	r.set(protocol.App{Kind: protocol.AppNone}, protocol.Settings{Volume: &v1})
	a := r.newAgent()
	expectCanceled(t, r.run(a, 2, nil))
	if r.dev.VolumeNow != 30 {
		t.Fatalf("volume = %d, want 30 at start", r.dev.VolumeNow)
	}
	// Somebody turns it down; a new config with the same volume leaves it alone.
	r.dev.VolumeNow = 10
	r.set(protocol.App{Kind: protocol.AppNone}, protocol.Settings{Volume: &v1, HeartbeatS: 30})
	expectCanceled(t, r.run(a, 2, nil))
	if r.dev.VolumeNow != 10 {
		t.Fatalf("volume = %d, an unchanged setting was applied again", r.dev.VolumeNow)
	}
	r.set(protocol.App{Kind: protocol.AppNone}, protocol.Settings{Volume: &v2})
	expectCanceled(t, r.run(a, 2, nil))
	if r.dev.VolumeNow != 60 {
		t.Fatalf("volume = %d, want 60 after the change", r.dev.VolumeNow)
	}
}

func TestUnsupportedVolumeIsNotRetriedForever(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	vol := 30
	r.set(protocol.App{Kind: protocol.AppNone}, protocol.Settings{Volume: &vol})
	r.dev.Err = device.ErrUnsupported
	expectCanceled(t, r.run(r.newAgent(), 5, nil))
	calls := 0
	for _, c := range r.dev.Calls() {
		if c == "set-volume" {
			calls++
		}
	}
	if calls != 1 {
		t.Fatalf("set-volume tried %d times", calls)
	}
	if !strings.Contains(r.status().LastError, "volume") {
		t.Fatalf("last_error = %q", r.status().LastError)
	}
}

func TestCommandIsNeverActedOnTwice(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	reply := `{"commands":[{"id":"once-1","action":"volume","args":{"level":30}}],"config_etag":"x"}`
	r.override.Store(&reply)
	a := r.newAgent()
	expectCanceled(t, r.run(a, 3, func(n int) {
		if n == 1 {
			r.dev.VolumeNow = 99 // if the second delivery were acted on, this would be 30 again
		}
	}))
	if r.dev.VolumeNow != 99 {
		t.Fatalf("volume = %d: the command ran again", r.dev.VolumeNow)
	}
	if got := r.posts.Load(); got != 3 {
		t.Fatalf("result posted %d times, want once per delivery", got)
	}
	b, _ := r.bodies.Load("once-1")
	if !strings.Contains(b.(string), `"ok":true`) {
		t.Fatalf("result body = %v", b)
	}
}

func TestInvalidCommandsAreDropped(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	reply := `{"commands":[{"id":"bad id!","action":"reboot"},{"id":"empty-1","action":""},{"id":"good-1","action":"reboot"}],"config_etag":"x"}`
	r.override.Store(&reply)
	expectCanceled(t, r.run(r.newAgent(), 1, nil))
	if r.dev.Rebooted != 1 {
		t.Fatalf("rebooted %d times", r.dev.Rebooted)
	}
	if _, ok := r.bodies.Load("bad id!"); ok {
		t.Error("a result was posted for an id that is not valid")
	}
	b, ok := r.bodies.Load("empty-1")
	if !ok || !strings.Contains(b.(string), `"ok":false`) || !strings.Contains(b.(string), "invalid") {
		t.Errorf("invalid command result = %v", b)
	}
}

func TestOnlyThirtyTwoCommandsPerReplyAreRun(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	var sb strings.Builder
	sb.WriteString(`{"commands":[`)
	for i := 0; i < 40; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `{"id":"v%d","action":"volume","args":{"level":%d}}`, i, i)
	}
	sb.WriteString(`],"config_etag":"x"}`)
	reply := sb.String()
	r.override.Store(&reply)
	expectCanceled(t, r.run(r.newAgent(), 1, nil))
	n := 0
	for _, c := range r.dev.Calls() {
		if c == "set-volume" {
			n++
		}
	}
	if n != protocol.MaxCommands {
		t.Fatalf("%d commands ran, want %d", n, protocol.MaxCommands)
	}
}

func TestSignedRemovalErasesTheIdentityAndEndsRun(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	r.set(r.host.apps["a"], protocol.Settings{})
	media, err := cache.New(r.dir, r.host.ts.Client(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	kv, err := store.New(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := kv.Put("operator-secret", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := media.Add(t.Context(), r.host.apps["b"].URL); err != nil {
		t.Fatal(err)
	}
	a := r.newAgent(func(o *Options) { o.Cache, o.Store = media, kv })
	n := 0
	err = r.run(a, 40, func(i int) {
		n = i
		if i == 2 {
			// The server keeps answering heartbeats with the same etag; only the periodic config check can
			// see the removal.
			if err := r.srv.Remove(r.id); err != nil {
				t.Fatal(err)
			}
		}
	})
	if !errors.Is(err, ErrRemoved) {
		t.Fatalf("Run = %v, want ErrRemoved", err)
	}
	if n >= 20 {
		t.Fatalf("the removal took %d rounds to notice", n)
	}
	for _, name := range []string{PairingFile, ConfigFile, "device.key"} {
		if _, err := os.Stat(r.dir.Path(name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s survived the removal: %v", name, err)
		}
	}
	// The previous operator's data goes with it: the bundle, the media, the store and the browser profile.
	if dir, _ := a.o.Bundles.Current(); dir != "" {
		t.Errorf("the bundle survived the removal: %s", dir)
	}
	if len(media.List()) != 0 {
		t.Error("the media cache survived the removal")
	}
	if _, ok, _ := kv.Get("operator-secret"); ok {
		t.Error("the store survived the removal")
	}
	for _, dir := range []string{"apps", "cache", "store"} {
		if es, _ := os.ReadDir(r.dir.Path(dir)); len(es) != 0 {
			t.Errorf("%s/ holds %d entries after the removal", dir, len(es))
		}
	}
	if r.kiosk.resets != 1 {
		t.Errorf("browser profile reset %d times, want 1", r.kiosk.resets)
	}
}

func TestResetWipesThePreviousOperatorsData(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	r.set(r.host.apps["a"], protocol.Settings{})
	expectCanceled(t, r.run(r.newAgent(), 4, nil))
	kv, _ := store.New(r.dir)
	kv.Put("k", []byte("v"))
	media, _ := cache.New(r.dir, r.host.ts.Client(), 1<<20)
	media.Add(t.Context(), r.host.apps["b"].URL)
	os.WriteFile(r.dir.Path("apps", "x.zip.part"), []byte("partial"), 0o600)
	r.dir.WriteJSON(WatchdogFile, map[string]any{})
	if err := Reset(r.dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{PairingFile, ConfigFile, "device.key", WatchdogFile} {
		if _, err := os.Stat(r.dir.Path(name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s survived the reset: %v", name, err)
		}
	}
	for _, dir := range []string{"apps", "cache", "store"} {
		if es, _ := os.ReadDir(r.dir.Path(dir)); len(es) != 0 {
			t.Errorf("%s/ holds %v after the reset", dir, es)
		}
	}
}

func TestRemovalFoundByARefetchCommand(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	a := r.newAgent()
	expectCanceled(t, r.run(a, 1, nil))
	if err := r.srv.Remove(r.id); err != nil {
		t.Fatal(err)
	}
	r.queue("refetch", "")
	if err := r.run(a, 10, nil); !errors.Is(err, ErrRemoved) {
		t.Fatalf("Run = %v, want ErrRemoved", err)
	}
}

func TestUnknownDeviceNeverErasesAndBacksOff(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	r.set(protocol.App{Kind: protocol.AppURL, URL: "https://cms.example.com/screen"}, protocol.Settings{HeartbeatS: 15})
	a := r.newAgent()
	expectCanceled(t, r.run(a, 8, func(n int) {
		if n == 2 {
			r.unknown.Store(true)
		}
	}))
	if r.sleeps[0] != 15*time.Second || r.sleeps[1] != 15*time.Second {
		t.Fatalf("early sleeps = %v", r.sleeps[:2])
	}
	for i, d := range r.sleeps[2:] {
		if d < 60*time.Second {
			t.Errorf("sleep %d after the 401 = %v, want at least 60s", i, d)
		}
	}
	for _, name := range []string{PairingFile, ConfigFile, "device.key"} {
		if _, err := os.Stat(r.dir.Path(name)); err != nil {
			t.Errorf("%s was erased: %v", name, err)
		}
	}
	if r.kiosk.stops != 0 || !strings.HasPrefix(r.kiosk.last(), "https://cms.example.com/screen#") {
		t.Errorf("the current app was not kept: shown %q, stopped %d", r.kiosk.shows, r.kiosk.stops)
	}
	if !strings.Contains(a.LastError(), "does not know this device") {
		t.Errorf("LastError = %q", a.LastError())
	}
	// When the server knows the device again, the message goes.
	r.unknown.Store(false)
	expectCanceled(t, r.run(a, 2, nil))
	if a.LastError() != "" {
		t.Errorf("LastError = %q after recovery", a.LastError())
	}
}

func TestRefusedConfigIsReportedAndOldOneKept(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	good := protocol.App{Kind: protocol.AppURL, URL: "https://cms.example.com/screen"}
	r.set(good, protocol.Settings{})
	a := r.newAgent()
	expectCanceled(t, r.run(a, 2, nil))
	// A config the agent must refuse: a volume out of range.
	bad := 500
	r.set(protocol.App{Kind: protocol.AppURL, URL: "https://evil.example.com/"}, protocol.Settings{Volume: &bad})
	expectCanceled(t, r.run(a, 3, nil))
	if got := a.CurrentApp(); got != good {
		t.Fatalf("CurrentApp = %+v", got)
	}
	if !strings.Contains(r.status().LastError, "volume") {
		t.Fatalf("last_error = %q", r.status().LastError)
	}
}

func TestShowFailureIsRetried(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	r.kiosk.showErr = errors.New("browser not ready")
	r.set(protocol.App{Kind: protocol.AppURL, URL: "https://cms.example.com/screen"}, protocol.Settings{})
	a := r.newAgent()
	expectCanceled(t, r.run(a, 2, nil))
	if !strings.Contains(a.LastError(), "browser not ready") || a.CurrentApp().Kind != "" {
		t.Fatalf("LastError %q, app %+v", a.LastError(), a.CurrentApp())
	}
	r.kiosk.showErr = nil
	expectCanceled(t, r.run(a, 2, nil))
	if a.CurrentApp().Kind != protocol.AppURL || a.LastError() != "" {
		t.Fatalf("LastError %q, app %+v", a.LastError(), a.CurrentApp())
	}
}

func TestNewChecksItsParts(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	full := func() Options {
		a := r.newAgent()
		return a.o
	}
	for name, mod := range map[string]func(*Options){
		"client": func(o *Options) { o.Client = nil },
		"state":  func(o *Options) { o.State = nil },
		"local":  func(o *Options) { o.Local = nil },
		"ops":    func(o *Options) { o.Ops = nil },
		"kiosk":  func(o *Options) { o.Kiosk = nil },
	} {
		o := full()
		mod(&o)
		if _, err := New(o); err == nil {
			t.Errorf("New accepted an agent with no %s", name)
		}
	}
}

func TestStatusLastErrorIsBounded(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	a := r.newAgent()
	a.setErr("x", errors.New(strings.Repeat("é", 2000)))
	if got := a.LastError(); len(got) > errorMax {
		t.Fatalf("LastError is %d bytes", len(got))
	}
}

func TestLogRotatesAndKeepsTwoFiles(t *testing.T) {
	t.Parallel()
	d, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	l, err := openLog(d, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for i := 0; i < 200; i++ {
		fmt.Fprintf(l, "line %03d %s\n", i, strings.Repeat("x", 40))
	}
	es, err := os.ReadDir(d.Path(LogDir))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	var total int64
	for _, e := range es {
		names = append(names, e.Name())
		// Read the file itself: on Windows a directory entry's size lags behind a file that is still open.
		b, err := os.ReadFile(filepath.Join(d.Path(LogDir), e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		total += int64(len(b))
		if len(b) > 1000 {
			t.Errorf("%s is %d bytes, over the limit", e.Name(), len(b))
		}
	}
	if len(names) != 2 || names[0] != LogFile || names[1] != LogFile+".1" {
		t.Fatalf("files = %v", names)
	}
	tail, err := l.Tail(LogUploadMax)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(tail), "line 199 "+strings.Repeat("x", 40)+"\n") {
		t.Fatalf("the newest line is missing from the tail: %q", tail[max(0, len(tail)-60):])
	}
	if int64(len(tail)) != total {
		t.Fatalf("tail has %d bytes, files hold %d", len(tail), total)
	}
	// A shorter tail starts on a line boundary.
	short, _ := l.Tail(100)
	if len(short) > 100 || !strings.HasPrefix(string(short), "line ") {
		t.Fatalf("short tail = %q", short)
	}
	// The log lives under the state directory with owner-only permissions.
	if st, err := os.Stat(filepath.Join(d.Path(LogDir), LogFile)); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) { // Windows has no unix modes
		t.Fatalf("log file: %v %v", st, err)
	}
}

func TestLogSurvivesBeingClosed(t *testing.T) {
	t.Parallel()
	d, _ := state.Open(t.TempDir())
	l, err := openLog(d, 1000)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if n, err := l.Write([]byte("x")); n != 1 || err != nil {
		t.Fatalf("write after close = %d, %v", n, err)
	}
}

func TestRebootIsNotRepeatedWhenItsResultWasLost(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	reply := `{"commands":[{"id":"boot-1","action":"reboot"}],"config_etag":"x"}`
	r.override.Store(&reply)
	r.failResults.Store(true)
	expectCanceled(t, r.run(r.newAgent(), 1, nil))
	if r.dev.Rebooted != 1 {
		t.Fatalf("rebooted %d times", r.dev.Rebooted)
	}
	if _, ok := r.bodies.Load("boot-1"); ok {
		t.Fatal("the result got through")
	}

	// After the boot the server delivers the same command again.
	r.failResults.Store(false)
	expectCanceled(t, r.run(r.newAgent(), 1, nil))
	if r.dev.Rebooted != 1 {
		t.Fatalf("rebooted %d times, want one in all", r.dev.Rebooted)
	}
	b, ok := r.bodies.Load("boot-1")
	if !ok || !strings.Contains(b.(string), `"ok":true`) {
		t.Fatalf("result = %v", b)
	}
}

func TestFailedRebootMayBeTriedAgain(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	reply := `{"commands":[{"id":"boot-2","action":"reboot"}],"config_etag":"x"}`
	r.override.Store(&reply)
	r.dev.Err = errors.New("no permission")
	expectCanceled(t, r.run(r.newAgent(), 1, nil))
	if _, err := os.Stat(r.dir.Path(RebootFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the reboot record stayed after a reboot that did not happen: %v", err)
	}
	r.dev.Err = nil
	expectCanceled(t, r.run(r.newAgent(), 1, nil))
	if r.dev.Rebooted != 1 {
		t.Fatalf("rebooted %d times", r.dev.Rebooted)
	}
}

func TestInstallDoesNotStopHeartbeatsOrTheSchedule(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	r.waitInstall = false
	utc := time.UTC
	r.clock.t = time.Date(2030, 3, 5, 21, 0, 0, 0, utc)
	r.set(r.host.apps["slow"], protocol.Settings{HeartbeatS: 600, Timezone: "UTC", OnOff: []protocol.OnOff{{On: "07:00", Off: "22:00"}}})
	a := r.newAgent()
	var beatsBefore int32
	err := r.run(a, 10, func(n int) {
		switch n {
		case 1:
			<-r.host.started // the download is under way and held
		case 8:
			beatsBefore = r.beats.Load()
			if r.kiosk.count() != 0 {
				t.Errorf("something was shown before the bundle arrived: %q", r.kiosk.shows)
			}
			r.host.letGo()
			r.waitInstall = true
		}
	})
	expectCanceled(t, err)
	if beatsBefore < 8 {
		t.Errorf("only %d heartbeats while the install was held", beatsBefore)
	}
	if len(r.dev.powers) != 2 || r.dev.powers[1].on || !r.dev.powers[1].at.Equal(time.Date(2030, 3, 5, 22, 0, 0, 0, utc)) {
		t.Errorf("display switches = %+v, want on at start and off at 22:00 while the install was held", r.dev.powers)
	}
	if !strings.Contains(r.kiosk.last(), "/app/index.html?v=") {
		t.Errorf("the bundle was not shown once it arrived: %q", r.kiosk.shows)
	}
}

func TestBundleThatFailsItsHashIsNotFetchedEveryHeartbeat(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	r.set(r.host.apps["bad"], protocol.Settings{HeartbeatS: 15})
	a := r.newAgent()
	expectCanceled(t, r.run(a, 20, nil))
	// Attempts at 0 s, 30 s, 90 s and 210 s of the 285 s: the wait doubles each time.
	if got := r.host.count("bad.zip"); got != 4 {
		t.Fatalf("bad.zip fetched %d times in 20 heartbeats, want 4", got)
	}
	if !strings.Contains(a.LastError(), "trying again") || r.kiosk.count() != 0 {
		t.Fatalf("LastError %q, shown %q", a.LastError(), r.kiosk.shows)
	}
	// A different bundle in the config starts over at once.
	r.set(r.host.apps["a"], protocol.Settings{HeartbeatS: 15})
	expectCanceled(t, r.run(a, 3, nil))
	if !strings.Contains(r.kiosk.last(), "/app/index.html?v=") || a.LastError() != "" {
		t.Fatalf("after a good bundle: LastError %q, shown %q", a.LastError(), r.kiosk.shows)
	}
}

func TestVersionsHaveDifferentAddresses(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	r.set(r.host.apps["a"], protocol.Settings{})
	a := r.newAgent()
	expectCanceled(t, r.run(a, 2, func(n int) {
		if n == 1 {
			r.set(r.host.apps["b"], protocol.Settings{})
		}
	}))
	if len(r.kiosk.shows) != 2 {
		t.Fatalf("shown %q", r.kiosk.shows)
	}
	u0, _, _ := strings.Cut(r.kiosk.shows[0], "#")
	u1, _, _ := strings.Cut(r.kiosk.shows[1], "#")
	if u0 == u1 || !strings.Contains(u0, "?v="+r.host.apps["a"].SHA256[:12]) {
		t.Fatalf("addresses %q and %q", u0, u1)
	}
}

func TestCommandsHaveATimeBudget(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	r.kiosk.onRestart = func() { r.clock.Add(2 * time.Minute) }
	var sb strings.Builder
	sb.WriteString(`{"commands":[`)
	for i := 1; i <= 5; i++ {
		if i > 1 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `{"id":"s%d","action":"restart_app"}`, i)
	}
	sb.WriteString(`],"config_etag":"x"}`)
	reply := sb.String()
	r.override.Store(&reply) // the server delivers all five again every round, as one with no results would
	var afterFirst int
	expectCanceled(t, r.run(r.newAgent(), 3, func(n int) {
		if n == 1 {
			afterFirst = r.kiosk.restarts
		}
	}))
	if afterFirst != 3 {
		t.Fatalf("%d commands ran in the first round, want 3 (2 minutes each, 5 minute budget)", afterFirst)
	}
	if r.kiosk.restarts != 5 {
		t.Fatalf("%d restarts in all, want each command once", r.kiosk.restarts)
	}
}

func TestRemovalCancelsARunningInstall(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	r.waitInstall = false
	r.set(r.host.apps["slow"], protocol.Settings{})
	a := r.newAgent()
	err := r.run(a, 10, func(n int) {
		switch n {
		case 1:
			<-r.host.started // the download is under way and held
			if err := r.srv.Remove(r.id); err != nil {
				t.Fatal(err)
			}
			r.queue("refetch", "") // the next round finds the removal
		}
	})
	if !errors.Is(err, ErrRemoved) {
		t.Fatalf("Run = %v, want ErrRemoved", err)
	}
	<-r.host.aborted // the held download was cut off
	if _, err := os.Stat(r.dir.Path("apps", "current.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an install wrote to the state directory: %v", err)
	}
	if a.inst != nil {
		t.Fatal("the install is still registered")
	}
	for _, name := range []string{PairingFile, ConfigFile, "device.key"} {
		if _, err := os.Stat(r.dir.Path(name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s survived the removal: %v", name, err)
		}
	}
}

// The loop sleeps through the heartbeat interval; a finished install must end that sleep and show the app.
func TestFinishedInstallWakesTheSleep(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	r.waitInstall = false
	r.set(r.host.apps["slow"], protocol.Settings{})
	a := r.newAgent()
	sleeping := make(chan time.Duration)
	a.o.Sleep = func(ctx context.Context, d time.Duration) error {
		select {
		case sleeping <- d:
		case <-ctx.Done():
			return ctx.Err()
		}
		<-ctx.Done() // the clock never moves: only a wake-up (or the end of the run) can end this sleep
		return ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()

	<-sleeping // the first round is over and the loop sleeps; the install is held
	<-r.host.started
	if r.kiosk.count() != 0 {
		t.Fatal("shown before the bundle arrived")
	}
	r.host.letGo()
	<-sleeping // only reached if the finished install ended the first sleep
	if !strings.Contains(r.kiosk.last(), "/app/index.html?v=") {
		t.Fatalf("the bundle was not shown after the wake-up: %q", r.kiosk.shows)
	}
	cancel()
	expectCanceled(t, <-done)
}

// A heartbeat reply is acted on only when a pinned server key signed it for this device and this heartbeat. A
// reply forged on the path (a TLS-intercepting proxy, say), meant for another device, or captured from an earlier
// heartbeat is ignored: no command runs, its config_etag is not followed, nothing is erased, and the status says
// why.
func TestHeartbeatRepliesNotSignedForThisRequestAreIgnored(t *testing.T) {
	t.Parallel()
	_, otherKey, _ := ed25519.GenerateKey(nil)
	other := "dev-someone-else"
	for name, forge := range map[string]func(r *loopRig){
		"forged":       func(r *loopRig) { r.replyKey.Store(&otherKey) },
		"wrong device": func(r *loopRig) { r.replyDevice.Store(&other) },
		"replayed":     func(r *loopRig) { r.replyTSShift.Store(-60) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newLoopRig(t)
			r.set(protocol.App{Kind: protocol.AppNone}, protocol.Settings{HeartbeatS: 30})
			expectCanceled(t, r.run(r.newAgent(), 1, nil)) // a config is stored
			cfgBefore, _ := os.ReadFile(r.dir.Path(ConfigFile))
			pairBefore, _ := os.ReadFile(r.dir.Path(PairingFile))

			reply := `{"commands":[{"id":"evil-1","action":"reboot"}],"config_etag":"\"evil\""}`
			r.override.Store(&reply)
			forge(r)
			a := r.newAgent()
			expectCanceled(t, r.run(a, 3, nil))
			if r.dev.Rebooted != 0 {
				t.Fatal("a command from a refused reply ran")
			}
			if _, ok := r.bodies.Load("evil-1"); ok {
				t.Fatal("a result was posted for a refused reply's command")
			}
			if !strings.Contains(a.LastError(), "heartbeat reply refused") {
				t.Fatalf("last_error = %q", a.LastError())
			}
			cfgAfter, _ := os.ReadFile(r.dir.Path(ConfigFile))
			pairAfter, _ := os.ReadFile(r.dir.Path(PairingFile))
			if string(cfgAfter) != string(cfgBefore) || string(pairAfter) != string(pairBefore) {
				t.Fatal("a refused reply changed the stored config or pairing")
			}

			// A properly signed reply is acted on again, and the complaint goes away.
			r.replyKey.Store(nil)
			r.replyDevice.Store(nil)
			r.replyTSShift.Store(0)
			expectCanceled(t, r.run(a, 1, nil))
			if r.dev.Rebooted != 1 {
				t.Fatalf("rebooted %d times after a good reply", r.dev.Rebooted)
			}
			if strings.Contains(a.LastError(), "heartbeat reply") {
				t.Fatalf("last_error = %q", a.LastError())
			}
		})
	}
}
