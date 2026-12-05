// SPDX-License-Identifier: Apache-2.0

package linux

import (
	"bytes"
	"context"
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
	waitingMessage      = "Waiting for network"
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
	// Runner runs systemctl. Default ExecRunner.
	Runner Runner
	// Probe checks that the server of a page can be reached; an error means it cannot. Default: an HTTP GET
	// that counts any answer as reachable.
	Probe func(ctx context.Context, pageURL string) error
	// Sleep waits between probes. Default: a real wait.
	Sleep func(ctx context.Context, d time.Duration) error
	// RetryEvery is the time between probes while the server cannot be reached. Default 15 seconds.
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
// A page on another server is only opened when that server can be reached. Until it can, the screen shows the
// agent's built-in status page, and the kiosk checks again every RetryEvery and opens the page as soon as the
// server answers.
type Kiosk struct {
	cfg KioskConfig
	dt  *devTools

	mu     sync.Mutex
	want   string             // the page the agent asked for
	cancel context.CancelFunc // ends the wait for the network, if one is running
	gen    int                // counts Shows and Stops, so a stale wait does nothing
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

// probeHTTP asks the page's server for the page. Any answer, even an error status, means the network and the
// server are there; the browser will show what the server says.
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
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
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
	shown := page
	if k.cfg.Offline != nil && needsNetwork(page) {
		if err := k.cfg.Probe(ctx, page); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if off := k.cfg.Offline(waitingMessage); off != "" {
				k.cfg.Log.Info("the app's server cannot be reached; showing the status page", "error", err)
				shown = off
				k.startWaitLocked(page)
			}
		}
	}
	return k.launchLocked(ctx, shown)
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

// startWaitLocked starts probing for page's server in the background; when it answers, the page replaces the
// status page.
func (k *Kiosk) startWaitLocked(page string) {
	ctx, cancel := context.WithCancel(context.Background())
	k.cancel = cancel
	gen := k.gen
	go func() {
		for {
			if err := k.cfg.Sleep(ctx, k.cfg.RetryEvery); err != nil {
				return
			}
			if k.cfg.Probe(ctx, page) != nil {
				continue
			}
			k.mu.Lock()
			defer k.mu.Unlock()
			if k.gen != gen {
				return // another page was asked for while the probe ran
			}
			k.cancel = nil
			k.cfg.Log.Info("the app's server can be reached; showing the app")
			if err := k.launchLocked(ctx, page); err != nil {
				k.cfg.Log.Warn("could not show the app", "error", err)
			}
			return
		}
	}()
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
	return k.dt.responsive(ctx) == nil, nil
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
