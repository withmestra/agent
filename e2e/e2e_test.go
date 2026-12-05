// SPDX-License-Identifier: Apache-2.0

//go:build e2e

// Package e2e runs the whole device journey in one process: a fake server, an agent with a fake browser and a
// fake machine, the real local server, the real bundle store and the real self-updater, all over loopback.
// It is off by default; run it with `go test -tags e2e ./e2e`.
package e2e

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"withmestra.com/agent/agent"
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
	"withmestra.com/agent/update"
	"withmestra.com/agent/update/layout"
)

const platform = "linux-amd64"

// maxSleeps bounds how many times the agent may wait in one phase. Every wait moves the injected clock, so the
// bound is on virtual time and never on real time.
const maxSleeps = 400

// clock is the device's and the server's clock. It moves only when the agent sleeps.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// kiosk is the fake browser. dead says, for the page on screen, that it never comes alive.
type kiosk struct {
	mu       sync.Mutex
	shown    []string
	restarts int
	resets   int
	dead     func(url string) bool
}

func (k *kiosk) Show(_ context.Context, u string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.shown = append(k.shown, u)
	return nil
}

func (k *kiosk) Restart(context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.restarts++
	return nil
}

func (k *kiosk) Alive(context.Context) (bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.dead != nil && len(k.shown) > 0 && k.dead(k.shown[len(k.shown)-1]) {
		return false, nil
	}
	return true, nil
}

func (k *kiosk) Stop(context.Context) error { return nil }

func (k *kiosk) ResetProfile(context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.resets++
	return nil
}

func (k *kiosk) last() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.shown) == 0 {
		return ""
	}
	return k.shown[len(k.shown)-1]
}

func (k *kiosk) restartCount() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.restarts
}

// driver runs the agent's waits as a script. Each call of sleep advances the clock by the time asked for and
// runs the current step; a step that returns true is finished, one that returns false runs again at the next
// wait. A step that waits for background work blocks on the wait's context, which the agent ends when that
// work finishes.
type driver struct {
	t      *testing.T
	clk    *clock
	cancel context.CancelFunc
	steps  []func(ctx context.Context) bool
	n      int
}

func (d *driver) sleep(ctx context.Context, wait time.Duration) error {
	d.clk.advance(wait)
	d.n++
	if d.n > maxSleeps {
		d.t.Errorf("the journey did not finish within %d waits", maxSleeps)
		d.cancel()
		return context.Canceled
	}
	if len(d.steps) == 0 {
		d.cancel()
		return context.Canceled
	}
	if d.steps[0](ctx) {
		d.steps = d.steps[1:]
		if len(d.steps) == 0 {
			d.cancel()
			return context.Canceled
		}
	}
	return nil
}

// bundle is a zipped app and the facts the config needs about it.
type bundle struct {
	zip    []byte
	sha    string
	marker string
}

func makeBundle(t *testing.T, marker string) bundle {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("index.html")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, "<!doctype html><title>"+marker+"</title>"); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return bundle{zip: buf.Bytes(), sha: hex.EncodeToString(sum[:]), marker: marker}
}

// rig is one run of the agent process over a state directory and an install root.
type rig struct {
	t       *testing.T
	state   *state.Dir
	bundles *appbundle.Store
	local   *localapi.Server
	ops     *device.Fake
	kiosk   *kiosk
	agent   *agent.Agent
	updater *update.Updater
	media   *cache.Cache
	kv      *store.Store
}

// boot wires an agent the way the run command does, for the build called version.
func boot(t *testing.T, ctx context.Context, d *state.Dir, root, serverURL string, clk *clock, sleep agent.Sleeper,
	hc *http.Client, relKey ed25519.PublicKey, version string) *rig {
	t.Helper()
	agent.Version = version
	r := &rig{t: t, state: d, ops: device.NewFake(), kiosk: &kiosk{}}
	var err error
	if r.bundles, err = appbundle.NewStore(d, hc); err != nil {
		t.Fatal(err)
	}
	media, err := cache.New(d, hc, 0)
	if err != nil {
		t.Fatal(err)
	}
	kv, err := store.New(d)
	if err != nil {
		t.Fatal(err)
	}
	panel := panelctl.NewIdle()
	t.Cleanup(func() { panel.Close() })
	r.local = localapi.New(localapi.Options{Bundle: r.bundles, Cache: media, Store: kv, Ops: r.ops, Panel: panel, Now: clk.now})
	if _, err := r.local.Start(ctx); err != nil {
		t.Fatal(err)
	}
	p, ok, err := agent.LoadPairing(d)
	if err != nil || !ok {
		t.Fatalf("not paired: %v", err)
	}
	key, err := devicekey.LoadOrCreate(d)
	if err != nil {
		t.Fatal(err)
	}
	cl := client.New(serverURL, key, p.DeviceID, clk.now)
	r.updater = update.New(update.Options{Client: cl, HTTP: hc, ReleaseKeys: []ed25519.PublicKey{relKey},
		Platform: platform, Version: version, Root: root})
	r.media, r.kv = media, kv
	r.agent, err = agent.New(agent.Options{Client: cl, Updater: r.updater, State: d, Bundles: r.bundles, Cache: media, Store: kv,
		Local: r.local, Ops: r.ops, Kiosk: r.kiosk, Panel: panel, Now: clk.now, Sleep: sleep})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// admin calls the fake server's admin API.
type admin struct {
	t    *testing.T
	base string
}

func (a admin) do(method, path string, body any) []byte {
	a.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			a.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, a.base+path, rd)
	if err != nil {
		a.t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		a.t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, out)
	}
	return out
}

func (a admin) config(id string, app protocol.App) {
	a.t.Helper()
	a.do("PUT", "/admin/devices/"+id+"/config", map[string]any{"app": app, "settings": map[string]any{}})
}

func (a admin) results(id string) []protocol.CommandResult {
	a.t.Helper()
	var rs []protocol.CommandResult
	if err := json.Unmarshal(a.do("GET", "/admin/devices/"+id+"/results", nil), &rs); err != nil {
		a.t.Fatal(err)
	}
	return rs
}

// connection reads the API address and token the page is given in the fragment of its address.
func connection(t *testing.T, pageURL string) (api, token string) {
	t.Helper()
	_, frag, ok := strings.Cut(pageURL, "#mestra-agent=")
	if !ok {
		t.Fatalf("no connection details in %q", pageURL)
	}
	raw, err := base64.RawURLEncoding.DecodeString(frag)
	if err != nil {
		t.Fatal(err)
	}
	var c struct{ API, Token string }
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c.API, c.Token
}

func get(t *testing.T, url, token string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

type goodRecord struct {
	Current *struct{ SHA256 string } `json:"current"`
	Good    *struct{ SHA256 string } `json:"good"`
}

func bundleMeta(t *testing.T, d *state.Dir) goodRecord {
	t.Helper()
	var m goodRecord
	if _, err := d.ReadJSON("apps/current.json", &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// installing reports whether the agent has started installing a bundle app and has not finished.
func installing(r *rig) bool { return strings.Contains(r.agent.LastError(), "installing app") }

// shows reports whether the page on screen has the text in its address.
func shows(r *rig, text string) bool { return strings.Contains(r.kiosk.last(), text) }

// installRoot makes <root>/versions/<v>/mestra-agent for each version and points current at the first.
func installRoot(t *testing.T, root string, versions ...string) {
	t.Helper()
	l := layout.Layout{Root: root}
	for _, v := range versions {
		if err := os.MkdirAll(l.Stage(v), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(l.Stage(v), layout.BinaryName), []byte("agent "+v), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := l.Commit(v); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Flip(versions[0]); err != nil {
		t.Fatal(err)
	}
}

// The journey: pair, claim, show a bundle app, call the device API as that app, take a screenshot, switch to a
// URL app, publish a release and update to it, then lose a bad bundle to the watchdog.
func TestJourney(t *testing.T) {
	// Not parallel: the agent's version is a package variable.
	oldVersion := agent.Version
	t.Cleanup(func() { agent.Version = oldVersion })

	clk := &clock{t: time.Now()}
	srv := fakeserver.New(fakeserver.Options{Now: clk.now})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	adm := admin{t: t, base: ts.URL}

	// The file server for bundles and the new agent build; bundles and releases must be https.
	good, bad := makeBundle(t, "good"), makeBundle(t, "bad")
	newBuild := []byte("the next agent build")
	files := http.NewServeMux()
	files.HandleFunc("/good.zip", func(w http.ResponseWriter, _ *http.Request) { w.Write(good.zip) })
	var badFetches atomic.Int32
	files.HandleFunc("/bad.zip", func(w http.ResponseWriter, _ *http.Request) { badFetches.Add(1); w.Write(bad.zip) })
	files.HandleFunc("/agent-0.2.0", func(w http.ResponseWriter, _ *http.Request) { w.Write(newBuild) })
	tls := httptest.NewTLSServer(files)
	defer tls.Close()
	hc := tls.Client()
	app := func(b bundle, name string) protocol.App {
		return protocol.App{Kind: protocol.AppBundle, URL: tls.URL + "/" + name + ".zip", SHA256: b.sha, Size: int64(len(b.zip)), Version: name}
	}

	dir := t.TempDir()
	d, err := state.Open(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "root")
	installRoot(t, root, "0.1.0")
	l := layout.Layout{Root: root}

	// Pair: the code is shown, the operator claims it.
	var code string
	pairSleep := func(context.Context, time.Duration) error {
		if code == "" {
			t.Error("pairing waited before showing a code")
			return context.Canceled
		}
		adm.do("POST", "/admin/claim", map[string]string{"code": code})
		return nil
	}
	if err := agent.PairNew(context.Background(), ts.URL, func(c string) { code = c }, d, pairSleep, clk.now); err != nil {
		t.Fatalf("pair: %v", err)
	}
	p, ok, err := agent.LoadPairing(d)
	if err != nil || !ok {
		t.Fatalf("not paired after the claim: %v", err)
	}
	id := p.DeviceID

	// Phase 1: the agent at 0.1.0 up to the update.
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	drv := &driver{t: t, clk: clk, cancel: cancel1}
	r := boot(t, ctx1, d, root, ts.URL, clk, drv.sleep, hc, srv.ReleasePublicKey(), "0.1.0")
	until := func(cond func() bool) func(context.Context) bool {
		return func(context.Context) bool { return cond() }
	}
	untilWoken := func(cond func() bool) func(context.Context) bool {
		return func(ctx context.Context) bool {
			if cond() {
				return true
			}
			<-ctx.Done() // the agent ends the wait when the background work it started finishes
			return false
		}
	}
	var api, token string
	var shotID string
	var newKeys []string
	drv.steps = []func(context.Context) bool{
		// The first beat found no config. The operator sets the bundle app.
		func(context.Context) bool {
			if srv.Status(id) == nil {
				t.Error("no heartbeat reached the server")
			}
			adm.config(id, app(good, "good"))
			return true
		},
		// The bundle installs in the background and is then shown. The wait for the install blocks, so it begins
		// only once the install has started (or even finished).
		until(func() bool { return installing(r) || shows(r, "/app/index.html?v=") }),
		untilWoken(func() bool { return strings.Contains(r.kiosk.last(), "/app/index.html?v=") }),
		// The page, as the app, calls the device API with its token.
		func(context.Context) bool {
			page := r.kiosk.last()
			if !strings.Contains(page, "?v="+good.sha[:12]+"#") {
				t.Errorf("the kiosk shows %q, want the good bundle", page)
			}
			api, token = connection(t, page)
			if code, _ := get(t, api+"/device", ""); code != 401 {
				t.Errorf("device API without a token: %d, want 401", code)
			}
			code, body := get(t, api+"/device", token)
			if code != 200 || !strings.Contains(string(body), `"bundle_version":"good"`) {
				t.Errorf("device API with the token: %d %s", code, body)
			}
			if code, body := get(t, strings.TrimSuffix(api, "/api/v1")+"/app/index.html", ""); code != 200 || !strings.Contains(string(body), good.marker) {
				t.Errorf("the bundle's page: %d %s", code, body)
			}
			var q struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(adm.do("POST", "/admin/devices/"+id+"/commands", protocol.Command{Action: protocol.ActionScreenshot}), &q); err != nil {
				t.Fatal(err)
			}
			shotID = q.ID
			return true
		},
		// The screenshot command runs and its image reaches the server.
		until(func() bool { return len(adm.results(id)) > 0 }),
		func(context.Context) bool {
			if rs := adm.results(id); len(rs) != 1 || !rs[0].OK {
				t.Errorf("screenshot result %+v", rs)
			}
			if got := adm.do("GET", "/admin/uploads/"+shotID, nil); !bytes.Equal(got, r.ops.Screen) {
				t.Errorf("uploaded screenshot %q, want %q", got, r.ops.Screen)
			}
			return true
		},
		// The server replaces its keys. The config that carries the new ones is signed by the old key; the
		// device pins the new ones, refuses the next heartbeat reply (still signed by the old key, since the
		// server does not yet know the device stored the rotation), fetches the config, which tells the server,
		// and from then on takes replies signed by the new key. A command sent after the rotation gets through.
		func(context.Context) bool {
			var rot struct {
				ServerKeys []string `json:"server_keys"`
			}
			if err := json.Unmarshal(adm.do("POST", "/admin/rotate", map[string]int{"count": 1}), &rot); err != nil {
				t.Fatal(err)
			}
			newKeys = rot.ServerKeys
			adm.do("POST", "/admin/devices/"+id+"/commands", protocol.Command{Action: protocol.ActionVolume, Args: json.RawMessage(`{"level":30}`)})
			return true
		},
		until(func() bool { return len(adm.results(id)) > 1 }),
		func(context.Context) bool {
			if rs := adm.results(id); !rs[1].OK {
				t.Errorf("volume result after the rotation %+v", rs[1])
			}
			if p, _, _ := agent.LoadPairing(d); len(p.ServerKeys) != 1 || p.ServerKeys[0] != newKeys[0] {
				t.Errorf("pinned keys after the rotation %v, want %v", p.ServerKeys, newKeys)
			}
			if r.ops.VolumeNow != 30 {
				t.Errorf("volume %d after the command", r.ops.VolumeNow)
			}
			return true
		},
		// Ten minutes of the bundle running on the injected clock make it the last good one.
		until(func() bool { g := bundleMeta(t, d).Good; return g != nil && g.SHA256 == good.sha }),
		// The operator switches to a URL app.
		func(context.Context) bool {
			adm.config(id, protocol.App{Kind: protocol.AppURL, URL: "https://app.example.com/screen"})
			return true
		},
		until(func() bool { return strings.HasPrefix(r.kiosk.last(), "https://app.example.com/screen#mestra-agent=") }),
		// A release is published and the operator asks the device to look for it. The update installs in the
		// background; the agent then ends the wait and stops with the update sentinel.
		func(context.Context) bool {
			sum := sha256.Sum256(newBuild)
			adm.do("PUT", "/admin/release", protocol.Release{Version: "0.2.0", Platform: platform, URL: tls.URL + "/agent-0.2.0",
				SHA256: hex.EncodeToString(sum[:]), Size: int64(len(newBuild))})
			adm.do("POST", "/admin/devices/"+id+"/commands", protocol.Command{Action: protocol.ActionRefetch})
			return true
		},
		// The update installs in the background. Once it has written its record there is nothing to wait for but
		// the agent noticing; before that, wait for the install to end the wait.
		func(ctx context.Context) bool {
			if rec, ok := l.Record(); ok && rec.State == layout.StatePending {
				return false
			}
			<-ctx.Done()
			return false
		},
	}
	err = r.agent.Run(ctx1)
	if !errors.Is(err, agent.ErrUpdated) {
		t.Fatalf("Run returned %v, want the update sentinel (exit 75)", err)
	}
	if len(drv.steps) != 1 {
		t.Fatalf("the journey stopped with %d steps left, want only the final wait", len(drv.steps))
	}
	cancel1()

	// The launcher's decision at the next start: the new version, counted as a start of a pending update.
	path, problems := l.Prepare()
	if len(problems) != 0 {
		t.Fatalf("launcher problems: %v", problems)
	}
	if path != l.Binary("0.2.0") {
		t.Fatalf("the launcher starts %s, want %s", path, l.Binary("0.2.0"))
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, newBuild) {
		t.Fatalf("installed build %q (%v)", got, err)
	}
	if rec, _ := l.Record(); rec.State != layout.StatePending || rec.From != "0.1.0" || rec.To != "0.2.0" || rec.Attempts != 1 {
		t.Fatalf("update record %+v", rec)
	}

	// Phase 2: the new build starts over the same state, confirms itself healthy, and then a bad bundle fails.
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	drv2 := &driver{t: t, clk: clk, cancel: cancel2}
	r2 := boot(t, ctx2, d, root, ts.URL, clk, drv2.sleep, hc, srv.ReleasePublicKey(), "0.2.0")
	r2.kiosk.dead = func(u string) bool { return strings.Contains(u, "?v="+bad.sha[:12]) }
	drv2.steps = []func(context.Context) bool{
		func(context.Context) bool {
			if rec, _ := l.Record(); rec.State != layout.StateGood {
				t.Errorf("the new build did not confirm itself: %+v", rec)
			}
			if got := r2.kiosk.last(); !strings.HasPrefix(got, "https://app.example.com/screen#mestra-agent=") {
				t.Errorf("after the restart the kiosk shows %q, want the stored URL app", got)
			}
			// Now the last good bundle is on disk, and the operator sends one that never comes up.
			adm.config(id, app(bad, "bad"))
			return true
		},
		until(func() bool { return installing(r2) || shows(r2, "?v="+bad.sha[:12]) }),
		untilWoken(func() bool { return shows(r2, "?v="+bad.sha[:12]) }),
		// Two dead checks make a restart; three restarts within ten minutes make a rollback.
		until(func() bool { return strings.Contains(r2.kiosk.last(), "?v="+good.sha[:12]) }),
	}
	if err := r2.agent.Run(ctx2); !errors.Is(err, context.Canceled) {
		t.Fatalf("second Run returned %v", err)
	}
	if len(drv2.steps) != 0 {
		t.Fatalf("the second journey stopped with %d steps left", len(drv2.steps))
	}
	if n := r2.kiosk.restartCount(); n != 3 {
		t.Errorf("the watchdog restarted the bad bundle %d times, want 3", n)
	}
	if dir, v := r2.bundles.Current(); filepath.Base(dir) != good.sha || v != "good" {
		t.Errorf("current bundle after the rollback is %s %q, want the good one", filepath.Base(dir), v)
	}
	if got := r2.agent.CurrentApp(); got.SHA256 != good.sha {
		t.Errorf("the agent's app after the rollback is %+v", got)
	}
	cancel2()

	// Phase 3: the agent starts again (a reboot) while the config still names the bad bundle. It shows the last
	// good bundle and never downloads the bad one again.
	ctx3, cancel3 := context.WithCancel(context.Background())
	defer cancel3()
	drv3 := &driver{t: t, clk: clk, cancel: cancel3}
	r3 := boot(t, ctx3, d, root, ts.URL, clk, drv3.sleep, hc, srv.ReleasePublicKey(), "0.2.0")
	fetched := badFetches.Load()
	beats := 0
	drv3.steps = []func(context.Context) bool{
		func(context.Context) bool { beats++; return beats > 5 },
	}
	if err := r3.agent.Run(ctx3); !errors.Is(err, context.Canceled) {
		t.Fatalf("third Run returned %v", err)
	}
	if !shows(r3, "?v="+good.sha[:12]) {
		t.Errorf("after a restart the kiosk shows %q, want the last good bundle", r3.kiosk.last())
	}
	if got := badFetches.Load(); got != fetched {
		t.Errorf("the rolled back bundle was downloaded again after a restart")
	}
	if dir, _ := r3.bundles.Current(); filepath.Base(dir) != good.sha {
		t.Errorf("current bundle after a restart is %s", filepath.Base(dir))
	}
	cancel3()

	// Phase 4: the server removes the device with a signed removal. The agent erases its identity and everything
	// the operator's apps left: bundles, cached media, stored values and the browser profile.
	ctx4, cancel4 := context.WithCancel(context.Background())
	defer cancel4()
	drv4 := &driver{t: t, clk: clk, cancel: cancel4}
	r4 := boot(t, ctx4, d, root, ts.URL, clk, drv4.sleep, hc, srv.ReleasePublicKey(), "0.2.0")
	if err := r4.kv.Put("operator-note", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := r4.media.Add(context.Background(), tls.URL+"/good.zip"); err != nil {
		t.Fatal(err)
	}
	drv4.steps = []func(context.Context) bool{
		func(context.Context) bool {
			if err := srv.Remove(id); err != nil {
				t.Fatal(err)
			}
			adm.do("POST", "/admin/devices/"+id+"/commands", protocol.Command{Action: protocol.ActionRefetch})
			return true
		},
		func(context.Context) bool { return false }, // the removal ends Run
	}
	if err := r4.agent.Run(ctx4); !errors.Is(err, agent.ErrRemoved) {
		t.Fatalf("fourth Run returned %v, want ErrRemoved", err)
	}
	if _, ok, _ := agent.LoadPairing(d); ok {
		t.Error("the pairing survived the removal")
	}
	if dir, _ := r4.bundles.Current(); dir != "" {
		t.Errorf("a bundle survived the removal: %s", dir)
	}
	if len(r4.media.List()) != 0 {
		t.Error("cached media survived the removal")
	}
	if _, ok, _ := r4.kv.Get("operator-note"); ok {
		t.Error("a stored value survived the removal")
	}
	if r4.kiosk.resets != 1 {
		t.Errorf("the browser profile was reset %d times, want 1", r4.kiosk.resets)
	}
}
