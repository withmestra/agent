// SPDX-License-Identifier: Apache-2.0

//go:build !windows

// The Linux kiosk: systemd units, Chromium policy files and unix file modes. It runs only on Linux (README,
// Platforms); macOS still runs these tests.

package linux

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"image"
	"image/png"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"withmestra.com/agent/agent"
)

var update = flag.Bool("update", false, "rewrite the golden unit files and the packaged copies")

var _ agent.Kiosk = (*Kiosk)(nil)

func TestUnitFilesMatchGolden(t *testing.T) {
	t.Parallel()
	c := DefaultUnitConfig()
	for name, got := range map[string]string{
		AgentUnitName: AgentUnit(c),
		KioskUnitName: KioskUnit(c),
	} {
		golden := filepath.Join("testdata", name)
		packaged := filepath.Join("..", "..", "packaging", "linux", name)
		if *update {
			for _, p := range []string{golden, packaged} {
				if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, p := range []string{golden, packaged} {
			want, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if string(want) != got {
				t.Errorf("%s differs from the generated unit (run: go test ./platform/linux -run TestUnitFilesMatchGolden -update)\n--- generated\n%s\n--- file\n%s", p, got, want)
			}
		}
	}
}

func TestUnitFilesAreSane(t *testing.T) {
	t.Parallel()
	c := DefaultUnitConfig()
	for name, unit := range map[string]string{AgentUnitName: AgentUnit(c), KioskUnitName: KioskUnit(c)} {
		if !strings.Contains(unit, "\nRestart=always\n") || !strings.Contains(unit, "\nRestartSec=") {
			t.Errorf("%s: no restart policy", name)
		}
	}
	k := KioskUnit(c)
	for _, want := range []string{"User=mestra-kiosk\n", "TTYPath=/dev/tty1\n", "PAMName=login\n", "cage -s -- chromium --kiosk --no-first-run " +
		"--noerrdialogs --disable-translate --remote-debugging-address=127.0.0.1 --remote-debugging-port="} {
		if !strings.Contains(k, want) {
			t.Errorf("kiosk unit lacks %q", want)
		}
	}
	if strings.Contains(AgentUnit(c), "User=") {
		t.Error("the agent unit must run as root (no User=)")
	}
	// The browser must be able to read everything its unit names: the agent's state directory is private.
	if strings.Contains(k, "--user-data-dir="+c.StateDir+"/") {
		t.Error("the browser profile is inside the agent's private state directory")
	}
}

func TestShowWritesTheURLAndRestartsTheUnit(t *testing.T) {
	t.Parallel()
	d := newState(t)
	ports := 0
	k, r := kioskWith(t, KioskConfig{State: d, FreePort: func() (int, error) { ports++; return 40123, nil }})
	const page = "http://127.0.0.1:5000/app/index.html#mestra-agent=abc"
	if err := k.Show(t.Context(), page); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(d.Path("kiosk-url")); string(got) != page {
		t.Fatalf("kiosk-url = %q", got)
	}
	if got, _ := os.ReadFile(d.Path("devtools-port")); strings.TrimSpace(string(got)) != "40123" {
		t.Fatalf("devtools-port = %q", got)
	}
	if want := []string{"systemctl restart mestra-agent-kiosk.service"}; !reflect.DeepEqual(r.all(), want) {
		t.Fatalf("commands = %q, want %q", r.all(), want)
	}
	// The port is chosen once and kept.
	if err := k.Show(t.Context(), "http://127.0.0.1:5000/app/other.html"); err != nil {
		t.Fatal(err)
	}
	if ports != 1 {
		t.Fatalf("FreePort called %d times, want 1", ports)
	}
	if got, _ := os.ReadFile(d.Path("kiosk-url")); string(got) != "http://127.0.0.1:5000/app/other.html" {
		t.Fatalf("kiosk-url = %q", got)
	}
	// A new Kiosk over the same state reuses the stored port.
	k2, _ := kioskWith(t, KioskConfig{State: d, FreePort: func() (int, error) { t.Error("port chosen again"); return 1, nil }})
	if err := k2.Show(t.Context(), page); err != nil {
		t.Fatal(err)
	}
}

func TestShowFailures(t *testing.T) {
	t.Parallel()
	k, r := kioskWith(t, KioskConfig{FreePort: func() (int, error) { return 40123, nil }})
	r.answer = func(c call) ([]byte, error) {
		return []byte("Failed to restart: Unit not found.\n"), errors.New("exit status 5")
	}
	err := k.Show(t.Context(), "http://127.0.0.1:5000/")
	if err == nil || !strings.Contains(err.Error(), "Unit not found") {
		t.Fatalf("err = %v, want systemctl's message", err)
	}
	k2, _ := kioskWith(t, KioskConfig{FreePort: func() (int, error) { return 0, errors.New("no ports") }})
	if err := k2.Show(t.Context(), "http://127.0.0.1:5000/"); err == nil || !strings.Contains(err.Error(), "no ports") {
		t.Fatalf("err = %v", err)
	}
}

func TestRestartShowsTheLastPageAgain(t *testing.T) {
	t.Parallel()
	d := newState(t)
	k, r := kioskWith(t, KioskConfig{State: d, FreePort: func() (int, error) { return 40123, nil }})
	if err := k.Restart(t.Context()); err == nil {
		t.Fatal("Restart before any Show succeeded")
	}
	if len(r.all()) != 0 {
		t.Fatalf("commands before any Show: %q", r.all())
	}
	k.Show(t.Context(), "http://127.0.0.1:5000/a")
	if err := k.Restart(t.Context()); err != nil {
		t.Fatal(err)
	}
	if want := []string{"systemctl restart mestra-agent-kiosk.service", "systemctl restart mestra-agent-kiosk.service"}; !reflect.DeepEqual(r.all(), want) {
		t.Fatalf("commands = %q", r.all())
	}
	if err := k.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	if last := r.all()[2]; last != "systemctl stop mestra-agent-kiosk.service" {
		t.Fatalf("Stop ran %q", last)
	}
}

func TestAliveNeedsTheUnitAndAnAnsweringBrowser(t *testing.T) {
	t.Parallel()
	dt := newFakeDevTools(t)
	d := newState(t)
	k, r := kioskWith(t, KioskConfig{State: d, FreePort: func() (int, error) { return dt.port, nil }})
	if err := k.Show(t.Context(), "http://127.0.0.1:5000/"); err != nil {
		t.Fatal(err)
	}
	ok, err := k.Alive(t.Context())
	if err != nil || !ok {
		t.Fatalf("Alive = %v, %v; want true", ok, err)
	}
	if got := r.all()[len(r.all())-1]; got != "systemctl is-active mestra-agent-kiosk.service" {
		t.Fatalf("last command %q", got)
	}
	if m := <-dt.Seen; m != "Runtime.evaluate" {
		t.Fatalf("DevTools got %q", m)
	}

	// The unit is not active: the browser is not asked.
	r.answer = func(c call) ([]byte, error) {
		if c.Args[0] == "is-active" {
			return []byte("inactive\n"), errors.New("exit status 3")
		}
		return nil, nil
	}
	if ok, err := k.Alive(t.Context()); ok || err != nil {
		t.Fatalf("inactive unit: Alive = %v, %v; want false, nil", ok, err)
	}
	select {
	case m := <-dt.Seen:
		t.Fatalf("the browser was asked (%s) although the unit is inactive", m)
	default:
	}

	// systemctl itself failed to run.
	r.answer = func(c call) ([]byte, error) { return nil, errors.New("executable file not found") }
	if _, err := k.Alive(t.Context()); err == nil {
		t.Fatal("no error when systemctl cannot run")
	}
}

func TestAliveFalseWhenDevToolsDoesNotAnswer(t *testing.T) {
	t.Parallel()
	for name, setup := range map[string]func(*fakeDevTools){
		// The fake reads the request and never replies; only the timeout can end the call.
		"silent":  func(f *fakeDevTools) { f.Respond = func(*srvWS, int, string) { f.wait() } },
		"no page": func(f *fakeDevTools) { f.NoPage = true },
		"wrong answer": func(f *fakeDevTools) {
			f.Respond = func(ws *srvWS, id int, _ string) {
				ws.reply(id, map[string]any{"result": map[string]any{"type": "number", "value": 3}})
			}
		},
		"exception": func(f *fakeDevTools) {
			f.Respond = func(ws *srvWS, id int, _ string) {
				ws.reply(id, map[string]any{"result": map[string]any{"type": "object"}, "exceptionDetails": map[string]any{"text": "boom"}})
			}
		},
		"error": func(f *fakeDevTools) {
			f.Respond = func(ws *srvWS, id int, _ string) { ws.replyError(id, -32000, "Target closed") }
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dt := newFakeDevTools(t)
			setup(dt)
			// The timeout is far shorter than the real 5 seconds. The silent fake never answers, so the result
			// does not depend on how fast the machine is.
			k, _ := kioskWith(t, KioskConfig{FreePort: func() (int, error) { return dt.port, nil }, AliveTimeout: 20 * time.Millisecond})
			if err := k.Show(t.Context(), "http://127.0.0.1:5000/"); err != nil {
				t.Fatal(err)
			}
			if ok, err := k.Alive(t.Context()); ok || err != nil {
				t.Fatalf("Alive = %v, %v; want false, nil", ok, err)
			}
		})
	}
}

func TestAliveFalseBeforeTheBrowserWasEverStarted(t *testing.T) {
	t.Parallel()
	k, _ := kioskWith(t, KioskConfig{})
	if ok, err := k.Alive(t.Context()); ok || err != nil {
		t.Fatalf("Alive = %v, %v", ok, err)
	}
}

func TestDevToolsHandlesEventsPingsAndFragments(t *testing.T) {
	t.Parallel()
	dt := newFakeDevTools(t)
	dt.Respond = func(ws *srvWS, id int, _ string) {
		ws.text([]byte(`{"method":"Page.frameNavigated","params":{}}`)) // an event, not our answer
		ws.text([]byte(`{"id":99,"result":{}}`))                        // an answer to something else
		ws.frame(0x80|opPing, []byte("hi"))                             // the client must pong, not fail
		body := []byte(`{"id":` + "1" + `,"result":{"result":{"type":"number","value":2}}}`)
		ws.frame(opText, body[:10]) // first fragment, FIN clear
		ws.frame(opContinuation, body[10:20])
		ws.frame(0x80|opContinuation, body[20:])
	}
	d := newState(t)
	if err := d.WriteJSON("devtools-port", dt.port); err != nil {
		t.Fatal(err)
	}
	if err := newDevTools(func() (string, error) { return devToolsAddr(d) }).responsive(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestDevToolsContextEndsACall(t *testing.T) {
	t.Parallel()
	dt := newFakeDevTools(t)
	dt.Respond = func(*srvWS, int, string) { dt.wait() }
	d := newState(t)
	d.WriteJSON("devtools-port", dt.port)
	ctx, cancel := context.WithCancel(t.Context())
	go func() { <-dt.Seen; cancel() }() // cancel once the request has arrived: the call is stuck waiting for the answer
	err := newDevTools(func() (string, error) { return devToolsAddr(d) }).responsive(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func noisePNG(t *testing.T, w, h int) []byte {
	t.Helper()
	rng := rand.New(rand.NewPCG(1, 2))
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for i := range img.Pix {
		img.Pix[i] = byte(rng.Uint32())
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestScreenshotDecodesAPNGFromDevTools(t *testing.T) {
	t.Parallel()
	dt := newFakeDevTools(t)
	// Noise does not compress: the reply is far over 64 KiB, which exercises the long frame length.
	dt.ScreenshotPNG = noisePNG(t, 320, 200)
	if len(dt.ScreenshotPNG) < 1<<16 {
		t.Fatalf("test image is only %d bytes", len(dt.ScreenshotPNG))
	}
	d := newState(t)
	d.WriteJSON("devtools-port", dt.port)
	o := NewOps(OpsConfig{State: d})
	got, err := o.Screenshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(got))
	if err != nil {
		t.Fatalf("the screenshot is not a PNG: %v", err)
	}
	if b := img.Bounds(); b.Dx() != 320 || b.Dy() != 200 {
		t.Fatalf("size %v", b)
	}
	if !bytes.Equal(got, dt.ScreenshotPNG) {
		t.Fatal("the bytes changed on the way")
	}
	if m := <-dt.Seen; m != "Page.captureScreenshot" {
		t.Fatalf("DevTools got %q", m)
	}
}

func TestScreenshotFailures(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		setup func(*fakeDevTools)
		port  bool
	}{
		"not a png": {func(f *fakeDevTools) { f.ScreenshotPNG = []byte("plain text") }, true},
		"error": {func(f *fakeDevTools) {
			f.Respond = func(ws *srvWS, id int, _ string) { ws.replyError(id, -32000, "no") }
		}, true},
		"no page": {func(f *fakeDevTools) { f.NoPage = true }, true},
		"no port": {func(*fakeDevTools) {}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dt := newFakeDevTools(t)
			tc.setup(dt)
			d := newState(t)
			if tc.port {
				d.WriteJSON("devtools-port", dt.port)
			}
			if _, err := NewOps(OpsConfig{State: d}).Screenshot(t.Context()); err == nil {
				t.Fatal("no error")
			}
		})
	}
	if _, err := NewOps(OpsConfig{}).Screenshot(t.Context()); err == nil {
		t.Fatal("no error without a state directory")
	}
}

// No network at boot. A page on another server is opened anyway; only when the browser shows its own error page
// (the navigation failed) does the status page replace it, and the page comes back as soon as its server answers.

type probeScript struct {
	up    atomic.Bool
	calls atomic.Int32
}

func (p *probeScript) probe(context.Context, string) error {
	p.calls.Add(1)
	if p.up.Load() {
		return nil
	}
	return errors.New("dial tcp: network is unreachable")
}

func offlineURL(msg string) string {
	return "http://127.0.0.1:5000/offline#message=" + strings.ReplaceAll(msg, " ", "+")
}

func TestAppIsOpenedOfflineAndTheStatusPageReplacesOnlyAFailedNavigation(t *testing.T) {
	t.Parallel()
	d := newState(t)
	dt := newFakeDevTools(t)
	var p probeScript
	sleepCh := make(chan struct{})
	sleep := func(ctx context.Context, _ time.Duration) error {
		select {
		case <-sleepCh:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	restarted := make(chan call, 8)
	k, r := kioskWith(t, KioskConfig{State: d, Offline: offlineURL, Probe: p.probe, Sleep: sleep,
		FreePort: func() (int, error) { return dt.port, nil }})
	r.each = restarted
	const app = "https://app.example.com/screen#mestra-agent=abc"
	page := func() string { b, _ := os.ReadFile(d.Path("kiosk-url")); return string(b) }

	// The network is down, but the app is opened: it may be reachable after all, or work offline.
	if err := k.Show(t.Context(), app); err != nil {
		t.Fatal(err)
	}
	<-restarted
	if page() != app {
		t.Fatalf("the browser was pointed at %q, want the app", page())
	}
	if p.calls.Load() != 0 {
		t.Fatal("probed before opening the app")
	}

	// The app loaded (from its service worker, say): the browser is on it, and nothing changes.
	loaded := app
	dt.HRef.Store(&loaded)
	sleepCh <- struct{}{}
	sleepCh <- struct{}{} // returns once the first round's check is done
	if page() != app || len(r.all()) != 1 {
		t.Fatalf("browser moved to %q (%q) although the app loaded", page(), r.all())
	}

	// Now the navigation fails: the browser shows its error page. The status page replaces it.
	failed := "chrome-error://chromewebdata/"
	dt.HRef.Store(&failed)
	sleepCh <- struct{}{}
	<-restarted
	if page() != offlineURL("Waiting for network") {
		t.Fatalf("after a failed navigation the browser is on %q", page())
	}

	// While the server stays down the status page stays.
	sleepCh <- struct{}{}
	sleepCh <- struct{}{}
	if page() != offlineURL("Waiting for network") || len(r.all()) != 2 {
		t.Fatalf("browser moved to %q before the server answered (%q)", page(), r.all())
	}

	// The server answers: the app comes back, and the watch goes on.
	p.up.Store(true)
	dt.HRef.Store(&loaded)
	sleepCh <- struct{}{}
	<-restarted
	if page() != app {
		t.Fatalf("browser is on %q, want the app", page())
	}
	if err := k.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestReachableAppIsOpenedAtOnce(t *testing.T) {
	t.Parallel()
	d := newState(t)
	var p probeScript
	p.up.Store(true)
	k, r := kioskWith(t, KioskConfig{State: d, Offline: offlineURL, Probe: p.probe, FreePort: func() (int, error) { return 1, nil }})
	const app = "https://app.example.com/screen#x"
	if err := k.Show(t.Context(), app); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(d.Path("kiosk-url")); string(got) != app || len(r.all()) != 1 {
		t.Fatalf("browser on %q after %q", got, r.all())
	}
}

func TestPagesOfTheAgentAreNeverProbed(t *testing.T) {
	t.Parallel()
	var p probeScript // down
	k, _ := kioskWith(t, KioskConfig{Offline: offlineURL, Probe: p.probe, FreePort: func() (int, error) { return 1, nil }})
	for _, page := range []string{
		"http://127.0.0.1:41873/app/index.html#mestra-agent=x",
		"http://localhost:41873/offline#message=hi",
		"data:text/html;charset=utf-8;base64,AAAA",
	} {
		if err := k.Show(t.Context(), page); err != nil {
			t.Fatal(err)
		}
	}
	if p.calls.Load() != 0 {
		t.Fatalf("%d probes of the agent's own pages", p.calls.Load())
	}
	for page, want := range map[string]bool{
		"https://app.example.com/": true, "http://10.0.0.5:8080/x": true, "http://[2001:db8::1]/": true,
		"http://127.0.0.1:1/": false, "http://localhost/": false, "http://[::1]:80/": false, "data:text/html,x": false, "": false,
	} {
		if got := needsNetwork(page); got != want {
			t.Errorf("needsNetwork(%q) = %v", page, got)
		}
	}
}

func TestANewPageEndsTheWaitForTheNetwork(t *testing.T) {
	t.Parallel()
	var p probeScript // stays down
	exited := make(chan struct{})
	var once sync.Once
	sleep := func(ctx context.Context, _ time.Duration) error {
		<-ctx.Done()
		once.Do(func() { close(exited) })
		return ctx.Err()
	}
	d := newState(t)
	k, _ := kioskWith(t, KioskConfig{State: d, Offline: offlineURL, Probe: p.probe, Sleep: sleep, FreePort: func() (int, error) { return 1, nil }})
	if err := k.Show(t.Context(), "https://app.example.com/a"); err != nil {
		t.Fatal(err)
	}
	if err := k.Show(t.Context(), "http://127.0.0.1:41873/app/index.html"); err != nil {
		t.Fatal(err)
	}
	<-exited
	if got, _ := os.ReadFile(d.Path("kiosk-url")); string(got) != "http://127.0.0.1:41873/app/index.html" {
		t.Fatalf("browser on %q", got)
	}
}

func TestStopEndsTheWaitForTheNetwork(t *testing.T) {
	t.Parallel()
	var p probeScript
	exited := make(chan struct{})
	sleep := func(ctx context.Context, _ time.Duration) error {
		<-ctx.Done()
		close(exited)
		return ctx.Err()
	}
	k, _ := kioskWith(t, KioskConfig{Offline: offlineURL, Probe: p.probe, Sleep: sleep, FreePort: func() (int, error) { return 1, nil }})
	if err := k.Show(t.Context(), "https://app.example.com/a"); err != nil {
		t.Fatal(err)
	}
	if err := k.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	<-exited
}

func TestWithoutAStatusPageTheAppIsOpenedAnyway(t *testing.T) {
	t.Parallel()
	var p probeScript
	d := newState(t)
	k, _ := kioskWith(t, KioskConfig{State: d, Probe: p.probe, FreePort: func() (int, error) { return 1, nil }})
	if err := k.Show(t.Context(), "https://app.example.com/a"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(d.Path("kiosk-url")); string(got) != "https://app.example.com/a" {
		t.Fatalf("browser on %q", got)
	}
}

func TestResetProfileStopsTheBrowserAndEmptiesItsProfile(t *testing.T) {
	t.Parallel()
	profile := filepath.Join(t.TempDir(), "chromium")
	for _, p := range []string{"Default/Local Storage/leveldb", "Default/IndexedDB", "Default/Service Worker"} {
		if err := os.MkdirAll(filepath.Join(profile, p), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(profile, "Default", "Cookies"), []byte("session=previous-operator"), 0o600)
	k, r := kioskWith(t, KioskConfig{ProfileDir: profile, FreePort: func() (int, error) { return 1, nil }})
	if err := k.Show(t.Context(), "http://127.0.0.1:5000/a"); err != nil {
		t.Fatal(err)
	}
	if err := k.ResetProfile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := r.all(); got[len(got)-1] != "systemctl stop mestra-agent-kiosk.service" {
		t.Fatalf("commands %q: the browser was not stopped", got)
	}
	es, err := os.ReadDir(profile)
	if err != nil || len(es) != 0 {
		t.Fatalf("profile after the reset: %v %v", es, err)
	}
	if err := k.Restart(t.Context()); err == nil {
		t.Fatal("Restart after a reset reopened the previous operator's page")
	}
	// A missing profile is not an error.
	k2, _ := kioskWith(t, KioskConfig{ProfileDir: filepath.Join(t.TempDir(), "none")})
	if err := k2.ResetProfile(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// When nothing listens on the DevTools port while the unit is active (another program took the port, so the
// browser could not open DevTools there), the port is given up after a few checks and the next start picks a
// new one.
func TestDevToolsPortIsPickedAgainWhenNothingAnswersOnIt(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := l.Addr().(*net.TCPAddr).Port
	l.Close() // nothing listens there now
	dt := newFakeDevTools(t)
	ports := []int{dead, dt.port}
	picks := 0
	d := newState(t)
	k, _ := kioskWith(t, KioskConfig{State: d, FreePort: func() (int, error) { p := ports[picks]; picks++; return p, nil }})
	if err := k.Show(t.Context(), "http://127.0.0.1:5000/"); err != nil {
		t.Fatal(err)
	}
	for i := range devToolsRepick {
		if ok, err := k.Alive(t.Context()); ok || err != nil {
			t.Fatalf("check %d: Alive = %v, %v", i, ok, err)
		}
		if _, err := os.Stat(d.Path("devtools-port")); (err == nil) != (i < devToolsRepick-1) {
			t.Fatalf("check %d: port file present = %v", i, err == nil)
		}
	}
	if err := k.Restart(t.Context()); err != nil {
		t.Fatal(err)
	}
	if picks != 2 {
		t.Fatalf("ports picked %d times, want 2", picks)
	}
	if ok, err := k.Alive(t.Context()); !ok || err != nil {
		t.Fatalf("on the new port: Alive = %v, %v", ok, err)
	}
}

// A browser that answers, even wrongly, is not a port problem: the count starts again.
func TestDevToolsPortIsKeptWhileSomethingAnswers(t *testing.T) {
	t.Parallel()
	dt := newFakeDevTools(t)
	dt.NoPage = true
	d := newState(t)
	k, _ := kioskWith(t, KioskConfig{State: d, FreePort: func() (int, error) { return dt.port, nil }})
	k.Show(t.Context(), "http://127.0.0.1:5000/")
	for range devToolsRepick * 2 {
		k.Alive(t.Context())
	}
	if _, err := os.Stat(d.Path("devtools-port")); err != nil {
		t.Fatalf("the port was dropped although DevTools answered: %v", err)
	}
}

// The managed policy names the origin of an app on another server, so it may call the device API on loopback
// under Chromium's Local Network Access rules, and goes away for the agent's own pages.
func TestPolicyFileFollowsTheApp(t *testing.T) {
	t.Parallel()
	policy := filepath.Join(t.TempDir(), "policies", "managed", "mestra-agent.json")
	k, _ := kioskWith(t, KioskConfig{PolicyFile: policy, ProfileDir: t.TempDir(), FreePort: func() (int, error) { return 1, nil }})
	if err := k.Show(t.Context(), "https://cms.example.com:8443/screen?x=1#mestra-agent=abc"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(policy)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string][]string
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	want := []string{"https://cms.example.com:8443"}
	if !reflect.DeepEqual(got["LocalNetworkAccessAllowedForUrls"], want) || !reflect.DeepEqual(got["LoopbackNetworkAllowedForUrls"], want) || len(got) != 2 {
		t.Fatalf("policy %s", b)
	}
	if st, _ := os.Stat(policy); st.Mode().Perm() != 0o644 {
		t.Fatalf("policy mode %v", st.Mode())
	}
	if strings.Contains(string(b), "abc") {
		t.Fatal("the token reached the policy file")
	}
	if err := k.Show(t.Context(), "http://127.0.0.1:41873/app/index.html"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(policy); !os.IsNotExist(err) {
		t.Fatalf("policy kept for a bundle app: %v", err)
	}
	// A reset removes it too: it names the previous operator's app.
	if err := k.Show(t.Context(), "https://cms.example.com/"); err != nil {
		t.Fatal(err)
	}
	if err := k.ResetProfile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(policy); !os.IsNotExist(err) {
		t.Fatalf("policy kept after a reset: %v", err)
	}
	// Without a policy file configured, nothing is written.
	k2, _ := kioskWith(t, KioskConfig{FreePort: func() (int, error) { return 1, nil }})
	if err := k2.Show(t.Context(), "https://cms.example.com/"); err != nil {
		t.Fatal(err)
	}
}

func TestKioskUnitNeverAllowsOtherOriginsIntoDevTools(t *testing.T) {
	t.Parallel()
	if strings.Contains(KioskUnit(DefaultUnitConfig()), "remote-allow-origins") {
		t.Fatal("the kiosk unit lets web pages connect to DevTools")
	}
}

// A server whose probe answers while the browser still cannot load the page must not flip the screen between
// the app and the status page every RetryEvery: each return to the app doubles the time spent on the status
// page, up to the cap.
func TestAFlappingPageBacksOffBetweenProbes(t *testing.T) {
	t.Parallel()
	d := newState(t)
	dt := newFakeDevTools(t)
	failed := "chrome-error://chromewebdata/"
	dt.HRef.Store(&failed) // the page never loads, whatever the probe says
	var p probeScript
	p.up.Store(true)
	const base = 15 * time.Second
	var mu sync.Mutex
	var waits []time.Duration
	reached := make(chan struct{})
	const rounds = 24
	sleep := func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		waits = append(waits, d)
		n := len(waits)
		mu.Unlock()
		if n == rounds {
			close(reached)
			<-ctx.Done()
			return ctx.Err()
		}
		return ctx.Err()
	}
	k, _ := kioskWith(t, KioskConfig{State: d, Offline: offlineURL, Probe: p.probe, Sleep: sleep, RetryEvery: base,
		FreePort: func() (int, error) { return dt.port, nil }})
	if err := k.Show(t.Context(), "https://app.example.com/screen#x"); err != nil {
		t.Fatal(err)
	}
	<-reached
	if err := k.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	// The browser is checked every base; the status page is probed after base, 2*base, 4*base, ... up to 5 min.
	var onStatus []time.Duration
	for _, w := range waits {
		if w != base {
			onStatus = append(onStatus, w)
		}
	}
	if len(onStatus) < 4 {
		t.Fatalf("waits %v: no backoff", waits)
	}
	for i := 1; i < len(onStatus); i++ {
		if want := min(onStatus[i-1]*2, maxProbeBackoff); onStatus[i] != want {
			t.Fatalf("wait %d on the status page was %v, want %v (all %v)", i, onStatus[i], want, waits)
		}
	}
	if last := onStatus[len(onStatus)-1]; last != maxProbeBackoff {
		t.Fatalf("the backoff stopped at %v, want the cap %v (all %v)", last, maxProbeBackoff, waits)
	}
}

// The probe wants a 2xx or 3xx answer: a server that answers with error pages is not ready to be shown.
func TestProbeNeedsAGoodAnswer(t *testing.T) {
	t.Parallel()
	for status, want := range map[int]bool{200: true, 204: true, 302: true, 404: false, 500: false, 503: false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if status == 302 {
				w.Header().Set("Location", "/elsewhere")
			}
			w.WriteHeader(status)
		}))
		err := probeHTTP(t.Context(), srv.URL+"/screen#frag")
		srv.Close()
		if (err == nil) != want {
			t.Errorf("status %d: probe error = %v, reachable want %v", status, err, want)
		}
	}
}

func TestProbeBacksOffWhileTheServerFails(t *testing.T) {
	t.Parallel()
	d := newState(t)
	dt := newFakeDevTools(t)
	failed := "chrome-error://chromewebdata/"
	dt.HRef.Store(&failed)
	var p probeScript // down: every probe fails
	const base = 10 * time.Second
	var mu sync.Mutex
	var waits []time.Duration
	reached := make(chan struct{})
	sleep := func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		waits = append(waits, d)
		n := len(waits)
		mu.Unlock()
		if n == 8 {
			close(reached)
			<-ctx.Done()
		}
		return ctx.Err()
	}
	k, _ := kioskWith(t, KioskConfig{State: d, Offline: offlineURL, Probe: p.probe, Sleep: sleep, RetryEvery: base,
		FreePort: func() (int, error) { return dt.port, nil }})
	if err := k.Show(t.Context(), "https://app.example.com/screen#x"); err != nil {
		t.Fatal(err)
	}
	<-reached
	k.Stop(t.Context())
	mu.Lock()
	defer mu.Unlock()
	want := []time.Duration{base, base, 2 * base, 4 * base, 8 * base, 16 * base, maxProbeBackoff, maxProbeBackoff}
	if !slices.Equal(waits, want) {
		t.Fatalf("waits %v, want %v", waits, want)
	}
}

func TestPolicyRefusesHostsThatAreNotPlainNames(t *testing.T) {
	t.Parallel()
	for page, ok := range map[string]bool{
		"https://app.example.com/x":      true,
		"https://app.example.com:8443/x": true,
		"http://10.1.2.3/x":              true,
		"http://[fd00::1]:8080/x":        true,
		"https://*.example.com/x":        false,
		"https://*/x":                    false,
		"https://app.*.com/x":            false,
		"https://exa mple.com/x":         false,
		"https://a,b.example.com/x":      false,
		"https://a%2Ab.example.com/x":    false,
	} {
		_, err := pageOrigin(page)
		if (err == nil) != ok {
			t.Errorf("pageOrigin(%q) error = %v, ok want %v", page, err, ok)
		}
	}
}
