// SPDX-License-Identifier: Apache-2.0

package linux

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"withmestra.com/agent/state"
)

// Runner runs an external program and returns what it printed (standard output and standard error together).
// When the program fails, the output is returned with the error. Everything in this package that runs a
// program takes a Runner, so tests never run real commands.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// ExecRunner is the Runner that runs real programs.
func ExecRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.Bytes(), err
}

const (
	defaultAliveTimeout = 5 * time.Second
	defaultRetryEvery   = 15 * time.Second
	// maxProbeBackoff caps the time between probes of a server that keeps failing or keeps losing the page.
	maxProbeBackoff = 5 * time.Minute
	// settledChecks is how many checks in a row must find the page loaded before the probe interval goes back
	// to RetryEvery.
	settledChecks  = 4
	waitingMessage = "Waiting for network"
	// devToolsRepick is how many checks in a row may find nothing listening on the DevTools port, while the
	// browser unit is active, before the port is given up (another program may hold it) and a new one is
	// picked at the next start.
	devToolsRepick = 4
	// DefaultPolicyFile is where Debian's and Raspberry Pi OS's Chromium read managed policies. The agent writes
	// the Local Network Access exception for the configured app's origin there.
	DefaultPolicyFile = "/etc/chromium/policies/managed/mestra-agent.json"
)

// KioskConfig configures a Kiosk. State is required; the other fields have working defaults.
type KioskConfig struct {
	// State is the agent's state directory. The kiosk writes the page address and the DevTools port in it.
	State *state.Dir
	// Offline returns the address of the agent's built-in status page with a message on it
	// (localapi.Server.OfflineURL). It is what the screen shows while the app's server cannot be reached.
	// Without it the browser is pointed at the app regardless.
	Offline func(message string) string
	// Unit is the systemd unit that runs the browser. Default KioskUnitName.
	Unit string
	// ProfileDir is the browser's profile directory, which ResetProfile empties. Default: chromium in
	// DefaultUnitConfig's KioskStateDir.
	ProfileDir string
	// PolicyFile, when set, is a Chromium managed policy file the kiosk keeps naming the origin of the page it
	// shows when that page is on another server, so the page may call the agent's device API on 127.0.0.1
	// under Chromium's Local Network Access rules. It is removed while the page is the agent's own. Empty
	// writes no policy. The agent uses DefaultPolicyFile.
	PolicyFile string
	// Runner runs systemctl. Default ExecRunner.
	Runner Runner
	// Probe checks that the server of a page can be reached; an error means it cannot. Default: an HTTP GET
	// that needs a 2xx or 3xx answer: a server that answers with error pages is not ready to be shown.
	Probe func(ctx context.Context, pageURL string) error
	// Sleep waits between probes. Default: a real wait.
	Sleep func(ctx context.Context, d time.Duration) error
	// RetryEvery is the time between checks of the browser, and the first time between probes while the server
	// cannot be reached; the probe interval then doubles, up to five minutes, for as long as the server fails
	// or the page keeps failing to load after the server answered. Default 15 seconds.
	RetryEvery time.Duration
	// FreePort returns a free loopback port for DevTools. Default: asks the system.
	FreePort func() (int, error)
	// AliveTimeout bounds the DevTools check in Alive. Default 5 seconds.
	AliveTimeout time.Duration
	// Log receives what the kiosk does in the background. Default: nowhere.
	Log *slog.Logger
}

// Kiosk shows pages full screen in the browser unit. It implements the agent's Kiosk interface.
//
// A page on another server is always opened, even when the network seems to be down: the server may still be
// reachable, and the page may have a service worker that works offline. The kiosk then watches the browser
// every RetryEvery: if the navigation failed (the browser shows its own error page), it shows the agent's
// built-in status page instead, checks the page's server every RetryEvery, and opens the page again as soon as
// the server answers.
type Kiosk struct {
	cfg KioskConfig
	dt  *devTools

	mu     sync.Mutex
	want   string             // the page the agent asked for
	cancel context.CancelFunc // ends the watch of the page, if one is running
	gen    int                // counts Shows and Stops, so a stale watch does nothing

	dtMu    sync.Mutex
	dtFails int // checks in a row that found nothing listening on the DevTools port
}

// NewKiosk returns a Kiosk for cfg.
func NewKiosk(cfg KioskConfig) *Kiosk {
	if cfg.Unit == "" {
		cfg.Unit = KioskUnitName
	}
	if cfg.ProfileDir == "" {
		cfg.ProfileDir = filepath.Join(DefaultUnitConfig().KioskStateDir, "chromium")
	}
	if cfg.Runner == nil {
		cfg.Runner = ExecRunner
	}
	if cfg.Probe == nil {
		cfg.Probe = probeHTTP
	}
	if cfg.Sleep == nil {
		cfg.Sleep = realSleep
	}
	if cfg.RetryEvery <= 0 {
		cfg.RetryEvery = defaultRetryEvery
	}
	if cfg.FreePort == nil {
		cfg.FreePort = freeLoopbackPort
	}
	if cfg.AliveTimeout <= 0 {
		cfg.AliveTimeout = defaultAliveTimeout
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	k := &Kiosk{cfg: cfg}
	k.dt = newDevTools(func() (string, error) { return devToolsAddr(cfg.State) })
	return k
}

func realSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func freeLoopbackPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// readDevToolsPort returns the DevTools port kept in the state directory.
func readDevToolsPort(d *state.Dir) (int, bool) {
	var port int
	ok, err := d.ReadJSON(devToolsPortFile, &port)
	if err != nil || !ok || port < 1 || port > 65535 {
		return 0, false
	}
	return port, true
}

func devToolsAddr(d *state.Dir) (string, error) {
	port, ok := readDevToolsPort(d)
	if !ok {
		return "", errors.New("linux: the browser has not been started yet (no DevTools port)")
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), nil
}

// devToolsPort returns the DevTools port, choosing and saving one the first time. The same port is used from
// then on, so a restarted browser and the screenshot code agree without telling each other.
func (k *Kiosk) devToolsPort() (int, error) {
	if port, ok := readDevToolsPort(k.cfg.State); ok {
		return port, nil
	}
	port, err := k.cfg.FreePort()
	if err != nil {
		return 0, fmt.Errorf("linux: pick a DevTools port: %w", err)
	}
	if err := k.cfg.State.WriteJSON(devToolsPortFile, port); err != nil {
		return 0, err
	}
	return port, nil
}

// needsNetwork reports whether showing page depends on a server elsewhere: pages served by the agent itself
// and data: pages do not.
func needsNetwork(page string) bool {
	u, err := url.Parse(page)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	h := u.Hostname()
	if h == "localhost" {
		return false
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return false
	}
	return true
}

// probeHTTP asks the page's server for the page and wants a 2xx or 3xx answer. An error page (4xx, 5xx) means
// the server is not ready: showing the app then would only trade the status page for the browser's view of the
// error.
func probeHTTP(ctx context.Context, page string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	u, err := url.Parse(page)
	if err != nil {
		return err
	}
	u.Fragment, u.RawFragment = "", ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return fmt.Errorf("the server answered %s", resp.Status)
	}
	return nil
}

// Show opens page full screen, replacing what is on screen. It writes the address where the browser unit reads
// it and restarts the unit. A page on another server whose server cannot be reached is replaced on screen by the
// agent's status page until the server answers.
func (k *Kiosk) Show(ctx context.Context, page string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.showLocked(ctx, page)
}

// Restart restarts the browser on the page it was showing.
func (k *Kiosk) Restart(ctx context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.want == "" {
		return errors.New("linux: no page has been shown yet")
	}
	return k.showLocked(ctx, k.want)
}

func (k *Kiosk) showLocked(ctx context.Context, page string) error {
	k.stopWaitLocked()
	k.want = page
	if err := k.writePolicy(page); err != nil {
		k.cfg.Log.Warn("could not write the browser policy", "error", err)
	}
	if err := k.launchLocked(ctx, page); err != nil {
		return err
	}
	if k.cfg.Offline != nil && needsNetwork(page) {
		k.startWatchLocked(page)
	}
	return nil
}

// writePolicy keeps the managed policy file naming the origin of page when it is on another server, and removes
// it otherwise. Chromium reads it when it starts, which the launch that follows does.
func (k *Kiosk) writePolicy(page string) error {
	if k.cfg.PolicyFile == "" {
		return nil
	}
	if !needsNetwork(page) {
		if err := os.Remove(k.cfg.PolicyFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	origin, err := pageOrigin(page)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(map[string][]string{
		"LocalNetworkAccessAllowedForUrls": {origin}, // Chromium 139 and later
		"LoopbackNetworkAllowedForUrls":    {origin}, // Chromium 146 and later, which splits loopback out
	}, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(k.cfg.PolicyFile)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".mestra-agent-policy-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(b, '\n'))
	if err == nil {
		err = tmp.Chmod(0o644)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), k.cfg.PolicyFile)
}

// pageOrigin is scheme://host[:port] of an http(s) page.
func pageOrigin(page string) (string, error) {
	u, err := url.Parse(page)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("linux: %q has no http(s) origin", page)
	}
	if !plainHost(u.Hostname()) {
		return "", fmt.Errorf("linux: %q has a host that cannot be named in a browser policy", page)
	}
	return u.Scheme + "://" + u.Host, nil
}

// plainHost reports whether h is only a host name or an address: letters, digits, hyphens and dots, or an
// IPv6 address. A pattern character such as '*' would turn the policy into an allowance for many origins.
func plainHost(h string) bool {
	if h == "" {
		return false
	}
	if ip := net.ParseIP(h); ip != nil {
		return true
	}
	for _, r := range h {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.', r == '_':
		default:
			return false
		}
	}
	return true
}

// launchLocked makes the browser unit open page.
func (k *Kiosk) launchLocked(ctx context.Context, page string) error {
	if _, err := k.devToolsPort(); err != nil {
		return err
	}
	if err := k.cfg.State.WriteFile(kioskURLFile, []byte(page)); err != nil {
		return err
	}
	return k.systemctl(ctx, "restart")
}

func (k *Kiosk) systemctl(ctx context.Context, verb string) error {
	out, err := k.cfg.Runner(ctx, "systemctl", verb, k.cfg.Unit)
	if err != nil {
		return fmt.Errorf("linux: systemctl %s %s: %w%s", verb, k.cfg.Unit, err, outputSuffix(out))
	}
	return nil
}

func outputSuffix(out []byte) string {
	s := strings.TrimSpace(string(out))
	if s == "" {
		return ""
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return ": " + s
}

func (k *Kiosk) stopWaitLocked() {
	k.gen++
	if k.cancel != nil {
		k.cancel()
		k.cancel = nil
	}
}

// startWatchLocked watches page, which is on another server, in the background until another page is shown or
// the browser is stopped. Every RetryEvery it asks the browser where it is: when the navigation failed, the
// status page replaces the browser's error page; while the status page is up, it checks the page's server, and
// opens the page again once the server answers.
func (k *Kiosk) startWatchLocked(page string) {
	ctx, cancel := context.WithCancel(context.Background())
	k.cancel = cancel
	gen := k.gen
	// relaunch shows what, unless another page was asked for meanwhile; it reports false when the watch is over.
	relaunch := func(what, why string) (ok, current bool) {
		k.mu.Lock()
		defer k.mu.Unlock()
		if k.gen != gen {
			return false, false
		}
		k.cfg.Log.Info(why)
		if err := k.launchLocked(ctx, what); err != nil {
			k.cfg.Log.Warn("could not switch the page", "error", err)
			return false, true
		}
		return true, true
	}
	go func() {
		onStatus := false
		delay := k.cfg.RetryEvery // the time between probes
		maxDelay := max(maxProbeBackoff, k.cfg.RetryEvery)
		returned := false // the app was opened again after the status page, and has not settled since
		settled := 0      // checks in a row that found the app loaded
		for {
			wait := k.cfg.RetryEvery
			if onStatus {
				wait = delay
			}
			if err := k.cfg.Sleep(ctx, wait); err != nil {
				return
			}
			if !onStatus {
				if !k.navigationFailed(ctx) {
					if settled++; settled >= settledChecks {
						delay, returned = k.cfg.RetryEvery, false
					}
					continue
				}
				settled = 0
				if returned { // the server answered but the page still failed: slow down
					delay = min(delay*2, maxDelay)
				}
				off := k.cfg.Offline(waitingMessage)
				if off == "" {
					continue
				}
				ok, current := relaunch(off, "the app could not be loaded; showing the status page")
				if !current {
					return
				}
				onStatus = ok
				continue
			}
			if k.cfg.Probe(ctx, page) != nil {
				delay = min(delay*2, maxDelay)
				continue
			}
			ok, current := relaunch(page, "the app's server can be reached; showing the app")
			if !current {
				return
			}
			onStatus = !ok
			returned = returned || ok
		}
	}()
}

// navigationFailed reports whether the browser is showing its own error page instead of the page: Chromium
// puts a page whose navigation failed at a chrome-error:// address. A browser that cannot be asked counts as
// not failed; the watchdog deals with a browser that is not running.
func (k *Kiosk) navigationFailed(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, k.cfg.AliveTimeout)
	defer cancel()
	u, err := k.dt.documentURL(ctx)
	return err == nil && strings.HasPrefix(u, "chrome-error:")
}

// Alive reports whether the browser unit is running and its page runs scripts: DevTools must answer a
// computation within the timeout (5 seconds unless configured).
func (k *Kiosk) Alive(ctx context.Context) (bool, error) {
	out, err := k.cfg.Runner(ctx, "systemctl", "is-active", k.cfg.Unit)
	state := strings.TrimSpace(string(out))
	if state == "" && err != nil {
		return false, fmt.Errorf("linux: systemctl is-active %s: %w", k.cfg.Unit, err)
	}
	if state != "active" {
		return false, nil // inactive, activating, failed: a normal answer, exit status 3
	}
	ctx, cancel := context.WithTimeout(ctx, k.cfg.AliveTimeout)
	defer cancel()
	err = k.dt.responsive(ctx)
	k.noteDevTools(err)
	return err == nil, nil
}

// noteDevTools counts checks in a row that found nothing listening on the DevTools port. After devToolsRepick
// of them the saved port is dropped, so the next start of the browser picks a free one: another program may
// have taken the port, and the browser cannot then open DevTools on it.
func (k *Kiosk) noteDevTools(err error) {
	var op *net.OpError
	refused := err != nil && errors.As(err, &op) && op.Op == "dial"
	k.dtMu.Lock()
	defer k.dtMu.Unlock()
	if !refused {
		k.dtFails = 0
		return
	}
	k.dtFails++
	if k.dtFails < devToolsRepick {
		return
	}
	k.dtFails = 0
	k.cfg.Log.Warn("nothing answers on the DevTools port; a new port is picked at the next browser start")
	if err := k.cfg.State.Remove(devToolsPortFile); err != nil {
		k.cfg.Log.Warn("could not drop the DevTools port", "error", err)
	}
}

// ResetProfile stops the browser unit and empties the browser's profile directory: cookies, local storage,
// IndexedDB, service workers and the HTTP cache of the previous operator's app. The directory itself stays, owned
// by the kiosk user. The next Show starts the browser with a fresh profile.
func (k *Kiosk) ResetProfile(ctx context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.stopWaitLocked()
	k.want = ""
	if err := k.systemctl(ctx, "stop"); err != nil {
		return err
	}
	// The policy names the previous operator's app; it goes with the profile.
	if err := k.writePolicy(""); err != nil {
		return fmt.Errorf("linux: remove the browser policy: %w", err)
	}
	es, err := os.ReadDir(k.cfg.ProfileDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("linux: the browser profile: %w", err)
	}
	var errs []error
	for _, e := range es {
		errs = append(errs, os.RemoveAll(filepath.Join(k.cfg.ProfileDir, e.Name())))
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("linux: empty the browser profile: %w", err)
	}
	return nil
}

// Stop closes the browser.
func (k *Kiosk) Stop(ctx context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.stopWaitLocked()
	return k.systemctl(ctx, "stop")
}
