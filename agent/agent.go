// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"withmestra.com/agent/appbundle"
	"withmestra.com/agent/cache"
	"withmestra.com/agent/client"
	"withmestra.com/agent/device"
	"withmestra.com/agent/localapi"
	"withmestra.com/agent/panelctl"
	"withmestra.com/agent/protocol"
	"withmestra.com/agent/state"
)

// Kiosk is the browser the agent shows the app in. The platform supplies it.
type Kiosk interface {
	// Show opens url full screen, replacing what is on screen.
	Show(ctx context.Context, url string) error
	// Restart restarts the browser on the page it was showing.
	Restart(ctx context.Context) error
	// Alive reports whether the browser is running and showing the page.
	Alive(ctx context.Context) (bool, error)
	// Stop closes the browser.
	Stop(ctx context.Context) error
}

const (
	// unknownDeviceBackoff is the least time between requests once the server has said it does not know the
	// device. The answer is unsigned, so the device keeps its identity and keeps asking.
	unknownDeviceBackoff = 60 * time.Second
	// resyncEvery is how many heartbeats pass before the config is fetched again even though the server's
	// config_etag matches. A conditional fetch is cheap, and it is how a removal that changes no etag is found.
	resyncEvery = 10
	// defaultGoodAfter is how many heartbeats in a row the app must be alive after it was shown before a
	// bundle counts as good.
	defaultGoodAfter = 3
	seenMax          = 256
	errorMax         = 512
)

// Options configure an Agent. Client, State, Local, Ops and Kiosk are required.
type Options struct {
	// Client talks to the server as the paired device.
	Client *client.Client
	// State is the state directory the pairing and config are stored in.
	State *state.Dir
	// Bundles installs bundle apps. Without it a bundle app cannot be shown.
	Bundles *appbundle.Store
	// Cache is the media cache the local device API serves. The agent only holds it for the code that wires
	// the parts together; it does not read it.
	Cache *cache.Cache
	// Local is the local server. Run starts it unless it is already running.
	Local *localapi.Server
	// Ops are the machine operations the commands and settings use.
	Ops device.Ops
	// Kiosk shows the app.
	Kiosk Kiosk
	// Panel is the display panel controller, the one the local server was given. The agent points it at the
	// panel in the settings. Nil means no panel control.
	Panel *panelctl.Control
	// Now is the clock. Default time.Now.
	Now func() time.Time
	// Sleep waits. Default RealSleep.
	Sleep Sleeper

	// Log, when set, also receives the agent's log lines (the log file always does).
	Log io.Writer
	// GoodAfterBeats is how many heartbeats in a row a newly shown bundle must be alive before it is marked
	// good. Default 3.
	GoodAfterBeats int
	// DiskFreeMB reports free space for the status. Default: the file system holding the state directory.
	DiskFreeMB func() (int64, error)
	// BootTime reports when the machine booted, unix seconds. Default: the system's uptime, or the time the
	// agent started where that is not available.
	BootTime func() (int64, error)
	// Update reports the self-update state for the status. Default: {"state": "off"}.
	Update func() protocol.UpdateStatus
}

// Agent is the running device agent: it sends heartbeats, runs the server's commands, follows the config, and
// applies the settings.
type Agent struct {
	o    Options
	sync *Syncer
	now  func() time.Time
	log  *slog.Logger
	logf *logFile
	// started is when Run began, the boot time on platforms that cannot report one.
	started time.Time

	// appMu guards the app fields below (want, haveWant, origin, settleSHA, settleLeft, rolledBack) and
	// serialises showing an app: applyApp (on the loop's goroutine) and Rollback (the watchdog's). It is held
	// across a bundle download, so it is kept apart from mu, which the status readers take.
	appMu sync.Mutex

	// Loop state: touched only by Run's goroutine, except the app fields guarded by appMu.
	cfg        protocol.Config
	haveCfg    bool
	sched      *Schedule
	schedOn    *bool // the display state the schedule last set
	volWant    *int
	volDone    bool
	want       protocol.App
	haveWant   bool
	origin     string // the app origin handed to the local server
	settleSHA  string // the bundle waiting to be marked good
	settleLeft int
	nextBeat   time.Time
	wait       time.Duration
	beats      int
	unknown    bool
	fatal      error
	seen       map[string]protocol.CommandResult
	seenOrder  []string
	rolledBack protocol.App // a bundle config that was rolled back and must not be installed again

	// Shared with other goroutines (status readers, the watchdog).
	mu       sync.Mutex
	applied  protocol.App
	errs     map[string]string
	restarts []time.Time
}

// New returns an Agent. It checks that the required parts are there.
func New(o Options) (*Agent, error) {
	switch {
	case o.Client == nil:
		return nil, errors.New("agent: no client")
	case o.State == nil:
		return nil, errors.New("agent: no state directory")
	case o.Local == nil:
		return nil, errors.New("agent: no local server")
	case o.Ops == nil:
		return nil, errors.New("agent: no device operations")
	case o.Kiosk == nil:
		return nil, errors.New("agent: no kiosk")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Sleep == nil {
		o.Sleep = RealSleep
	}
	if o.GoodAfterBeats <= 0 {
		o.GoodAfterBeats = defaultGoodAfter
	}
	if o.DiskFreeMB == nil {
		dir := o.State.Path()
		o.DiskFreeMB = func() (int64, error) { return diskFreeMB(dir) }
	}
	a := &Agent{
		log:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		o:    o,
		sync: NewSyncer(o.Client, o.State),
		now:  o.Now,
		seen: map[string]protocol.CommandResult{},
		errs: map[string]string{},
	}
	if o.BootTime == nil {
		o.BootTime = func() (int64, error) { return bootTime(a.now()) }
		a.o.BootTime = o.BootTime
	}
	return a, nil
}

// LastError is what the agent last failed at, as the status reports it: a refused config, an app that did not
// install, a setting that could not be applied. It is empty when nothing is wrong.
func (a *Agent) LastError() string {
	a.mu.Lock()
	keys := make([]string, 0, len(a.errs))
	for k := range a.errs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys)+1)
	if e := a.sync.LastError(); e != "" {
		parts = append(parts, e)
	}
	for _, k := range keys {
		parts = append(parts, a.errs[k])
	}
	a.mu.Unlock()
	return truncate(strings.Join(parts, "; "), errorMax)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

func (a *Agent) setErr(area string, err error) {
	a.mu.Lock()
	a.errs[area] = err.Error()
	a.mu.Unlock()
	a.log.Warn("problem", "area", area, "error", err)
}

func (a *Agent) clearErr(area string) {
	a.mu.Lock()
	delete(a.errs, area)
	a.mu.Unlock()
}

// CurrentApp returns the app the agent last showed.
func (a *Agent) CurrentApp() protocol.App {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.applied
}

// NoteRestart records that the app was restarted now. It feeds restarts_1h in the status. The code that
// watches the app calls it.
func (a *Agent) NoteRestart() {
	a.mu.Lock()
	a.restarts = append(a.restarts, a.now())
	a.mu.Unlock()
}

func (a *Agent) restartsLastHour() int {
	cut := a.now().Add(-time.Hour)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.restarts = slices.DeleteFunc(a.restarts, func(t time.Time) bool { return !t.After(cut) })
	return len(a.restarts)
}

// Rollback makes the last bundle that was marked good the current app again and shows it, for the code that
// watches the app. It reports false, with no error, when there is no earlier good bundle. The config that
// asked for the bundle that was rolled back is not installed again; a different config is. It is safe to call
// while Run is running.
func (a *Agent) Rollback(ctx context.Context) (bool, error) {
	if a.o.Bundles == nil {
		return false, errors.New("agent: no bundle store")
	}
	a.appMu.Lock()
	defer a.appMu.Unlock()
	ok, err := a.o.Bundles.Rollback()
	if err != nil || !ok {
		return false, err
	}
	a.rolledBack = a.want
	a.settleSHA = ""
	a.origin = ""
	a.o.Local.SetAppOrigin("")
	if err := a.o.Kiosk.Show(ctx, a.o.Local.AppURL(protocol.App{Kind: protocol.AppBundle})); err != nil {
		return true, fmt.Errorf("agent: show the previous app: %w", err)
	}
	dir, version := a.o.Bundles.Current()
	a.mu.Lock()
	a.applied = protocol.App{Kind: protocol.AppBundle, SHA256: filepath.Base(dir), Version: version}
	a.mu.Unlock()
	return true, nil
}

// idleHTML is shown when the config has no app.
const idleHTML = `<!doctype html><meta charset="utf-8"><title>Mestra Agent</title>` +
	`<body style="margin:0;height:100vh;display:grid;place-items:center;background:black;color:silver;font:3vmin system-ui,sans-serif">` +
	`<p style="text-align:center">Mestra Agent<br><small>Waiting for content</small></p>`

// IdleURL is the page shown when the config has no app.
func IdleURL() string {
	return "data:text/html;charset=utf-8;base64," + base64.StdEncoding.EncodeToString([]byte(idleHTML))
}

// Run runs the agent until ctx ends or the server removes the device. It starts from the stored config, so a
// device with no network shows its last app. It returns ctx's error when ctx ends, and ErrRemoved after the
// server removed the device: Run has already erased the pairing and the device key (see Reset), and the caller
// pairs again or exits. Other failures (the network, the server) are
// retried and never end Run.
func (a *Agent) Run(ctx context.Context) error {
	lf, lerr := openLog(a.o.State, LogFileMax)
	var w io.Writer = io.Discard
	if lerr == nil {
		a.logf = lf
		defer lf.Close()
		w = lf
	}
	if a.o.Log != nil {
		w = io.MultiWriter(w, a.o.Log)
	}
	a.log = slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{ReplaceAttr: func(_ []string, at slog.Attr) slog.Attr {
		if at.Key == slog.TimeKey {
			at.Value = slog.StringValue(a.now().UTC().Format(time.RFC3339))
		}
		return at
	}}))
	if lerr != nil {
		a.log.Warn("no log file", "error", lerr)
	}
	a.started = a.now()
	a.log.Info("agent started", "version", Version)

	if a.o.Local.AppURL(protocol.App{Kind: protocol.AppBundle}) == "" {
		if _, err := a.o.Local.Start(ctx); err != nil {
			return fmt.Errorf("agent: local server: %w", err)
		}
	}

	if cfg, ok, err := LoadConfig(a.o.State); err != nil {
		a.setErr("config", err)
	} else if ok {
		a.applyConfig(ctx, cfg)
	}
	a.applyApp(ctx)

	for {
		now := a.now()
		if !now.Before(a.nextBeat) {
			a.beat(ctx)
			if a.fatal != nil {
				return a.fatal
			}
		}
		a.applyVolume(ctx)
		a.applySchedule(ctx)

		now = a.now()
		if a.nextBeat.Sub(now) > a.wait {
			a.nextBeat = now.Add(a.wait) // the clock went back; do not wait out the difference
		}
		wake := a.nextBeat
		if t := a.sched.Next(now); !t.IsZero() && t.Before(wake) {
			wake = t
		}
		if err := a.o.Sleep(ctx, max(wake.Sub(now), 0)); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
	}
}

// interval is the time between heartbeats.
func (a *Agent) interval() time.Duration {
	return time.Duration(a.cfg.Settings.Heartbeat()) * time.Second
}

// beat is one round: heartbeat, commands, config, then retrying whatever is pending.
func (a *Agent) beat(ctx context.Context) {
	now := a.now()
	a.unknown = false
	alive := a.alive(ctx)
	st := a.status(ctx, alive)

	reply, err := a.o.Client.Heartbeat(ctx, st)
	switch {
	case errors.Is(err, client.ErrUnknownDevice):
		a.markUnknown()
		a.syncConfig(ctx) // a signed removal, if there is one, is found here
	case err != nil:
		a.log.Warn("heartbeat failed", "error", err)
	default:
		a.clearErr("server")
		a.beats++
		a.handleCommands(ctx, reply)
		if a.fatal == nil && (reply.ConfigETag != a.storedETag() || a.beats%resyncEvery == 0) {
			a.syncConfig(ctx)
		}
	}
	if a.fatal != nil {
		return
	}
	a.reconcile(ctx, alive)

	a.wait = a.interval()
	if a.unknown {
		a.wait = max(a.wait, unknownDeviceBackoff)
	}
	a.nextBeat = now.Add(a.wait)
}

func (a *Agent) markUnknown() {
	a.unknown = true
	a.setErr("server", errors.New("the server does not know this device; keeping the current app and asking again"))
}

// storedETag is the ETag of the config the device holds, "" when it has none.
func (a *Agent) storedETag() string {
	sc, _, ok, err := readStored(a.o.State)
	if err != nil || !ok {
		return ""
	}
	return sc.ETag
}

// syncConfig fetches the config and applies it when it changed.
func (a *Agent) syncConfig(ctx context.Context) error {
	cfg, changed, err := a.sync.Fetch(ctx)
	switch {
	case errors.Is(err, ErrRemoved):
		a.log.Warn("the server removed this device; erasing the pairing")
		if rerr := Reset(a.o.State); rerr != nil {
			a.log.Error("reset failed", "error", rerr)
		}
		a.fatal = ErrRemoved
	case errors.Is(err, ErrNotPaired):
		a.fatal = err
	case errors.Is(err, client.ErrUnknownDevice):
		a.markUnknown()
	case err != nil:
		a.log.Warn("config fetch failed", "error", err)
	case changed:
		a.log.Info("config changed", "seq", cfg.Seq)
		a.applyConfig(ctx, cfg)
	}
	return err
}

// applyConfig takes a config the device accepted into use: the settings first (they do not depend on the
// network), the app next.
func (a *Agent) applyConfig(ctx context.Context, cfg protocol.Config) {
	prev, had := a.cfg, a.haveCfg
	a.cfg, a.haveCfg = cfg, true
	s := cfg.Settings
	a.o.Local.SetTimeZone(s.Timezone)

	if !had || prev.Settings.Timezone != s.Timezone || !reflect.DeepEqual(prev.Settings.OnOff, s.OnOff) || a.sched == nil {
		sched, err := NewSchedule(s.Timezone, s.OnOff, time.Local)
		if err != nil && sched == nil {
			a.setErr("schedule", err)
			sched, _ = NewSchedule("", nil, time.Local)
		} else if err != nil {
			a.setErr("schedule", err) // an unknown zone: the schedule runs in the system's
		} else {
			a.clearErr("schedule")
		}
		a.sched = sched
		a.schedOn = nil
	}

	switch {
	case s.Volume == nil:
		a.volWant, a.volDone = nil, false
	case a.volWant == nil || *a.volWant != *s.Volume:
		v := *s.Volume
		a.volWant, a.volDone = &v, false
	}

	if a.o.Panel != nil {
		if err := a.o.Panel.Reconfigure(s.Panel); err != nil {
			a.setErr("panel", err)
		} else {
			a.clearErr("panel")
		}
	}

	a.appMu.Lock()
	a.want, a.haveWant = cfg.App, true
	a.appMu.Unlock()
}

// reconcile does what is pending: the app, and marking a new bundle good once it has stayed up for enough
// heartbeats in a row.
func (a *Agent) reconcile(ctx context.Context, alive bool) {
	a.appMu.Lock()
	defer a.appMu.Unlock()
	if a.applyAppLocked(ctx) || a.settleSHA == "" {
		return // a bundle shown just now has not been watched yet
	}
	if !alive {
		a.settleLeft = a.o.GoodAfterBeats
		return
	}
	a.settleLeft--
	if a.settleLeft > 0 {
		return
	}
	sha := a.settleSHA
	a.settleSHA = ""
	if err := a.o.Bundles.MarkGood(sha); err != nil {
		a.log.Warn("could not mark the app good", "error", err)
	}
}

// sameApp reports whether two configs name the app that is already on screen: a bundle is identified by its
// hash, a URL app by its URL.
func sameApp(x, y protocol.App) bool {
	if x.Kind != y.Kind {
		return false
	}
	switch x.Kind {
	case protocol.AppBundle:
		return x.SHA256 == y.SHA256
	case protocol.AppURL:
		return x.URL == y.URL
	}
	return true
}

// applyApp shows the wanted app if it is not the one on screen.
func (a *Agent) applyApp(ctx context.Context) {
	a.appMu.Lock()
	defer a.appMu.Unlock()
	a.applyAppLocked(ctx)
}

// applyAppLocked is applyApp with appMu held. The old app stays on screen until the new one is ready: a bundle
// is downloaded and installed first, and a failure leaves everything as it was and is tried again at the next
// heartbeat. It reports whether it showed a new app.
func (a *Agent) applyAppLocked(ctx context.Context) (switched bool) {
	a.mu.Lock()
	applied := a.applied
	a.mu.Unlock()
	if a.haveWant && sameApp(a.want, applied) && applied.Kind != "" {
		a.clearErr("app")
	}
	if !a.haveWant || (applied.Kind != "" && sameApp(a.want, applied)) || (a.rolledBack.Kind != "" && a.want == a.rolledBack) {
		return false
	}
	app := a.want
	var target, origin string
	switch app.Kind {
	case protocol.AppBundle:
		if a.o.Bundles == nil {
			a.setErr("app", errors.New("this agent has no place to keep a bundle app"))
			return false
		}
		if _, err := a.o.Bundles.Install(ctx, app); err != nil {
			a.setErr("app", fmt.Errorf("install app: %w", err))
			return false
		}
		target = a.o.Local.AppURL(app)
	case protocol.AppURL:
		origin = app.URL
		target = a.o.Local.AppURL(app)
	default:
		target = IdleURL()
	}
	if target == "" {
		a.setErr("app", errors.New("the local server is not running"))
		return false
	}
	prevOrigin := a.origin
	a.o.Local.SetAppOrigin(origin)
	a.origin = origin
	if err := a.o.Kiosk.Show(ctx, target); err != nil {
		a.o.Local.SetAppOrigin(prevOrigin)
		a.origin = prevOrigin
		a.setErr("app", fmt.Errorf("show app: %w", err))
		return false
	}
	a.clearErr("app")
	a.mu.Lock()
	a.applied = app
	a.mu.Unlock()
	a.rolledBack = protocol.App{}
	a.log.Info("showing app", "kind", app.Kind, "version", app.Version)
	if app.Kind == protocol.AppBundle {
		a.settleSHA, a.settleLeft = app.SHA256, a.o.GoodAfterBeats
	} else {
		a.settleSHA = ""
	}
	return true
}

// applyVolume sets the volume the config asks for, once per change.
func (a *Agent) applyVolume(ctx context.Context) {
	if a.volWant == nil || a.volDone {
		return
	}
	err := a.o.Ops.SetVolume(ctx, *a.volWant)
	switch {
	case err == nil:
		a.volDone = true
		a.clearErr("volume")
	case errors.Is(err, device.ErrUnsupported):
		a.volDone = true
		a.setErr("volume", errors.New("this device cannot set the volume"))
	default:
		a.setErr("volume", fmt.Errorf("set volume: %w", err))
	}
}

// applySchedule switches the display when the on/off schedule says it should be in the other state.
func (a *Agent) applySchedule(ctx context.Context) {
	if !a.sched.Active() {
		a.schedOn = nil
		return
	}
	on := a.sched.On(a.now())
	if a.schedOn != nil && *a.schedOn == on {
		return
	}
	err := a.o.Ops.SetDisplayPower(ctx, on)
	switch {
	case err == nil:
		a.schedOn = &on
		a.clearErr("display")
	case errors.Is(err, device.ErrUnsupported):
		a.schedOn = &on
		a.setErr("display", errors.New("this device cannot switch the display on and off"))
	default:
		a.setErr("display", fmt.Errorf("switch display: %w", err))
	}
}

// alive asks the kiosk whether the app is up.
func (a *Agent) alive(ctx context.Context) bool {
	ok, err := a.o.Kiosk.Alive(ctx)
	if err != nil {
		a.log.Warn("kiosk status failed", "error", err)
		return false
	}
	return ok
}

// status builds the heartbeat's status.
func (a *Agent) status(ctx context.Context, alive bool) protocol.Status {
	a.mu.Lock()
	app := a.applied
	a.mu.Unlock()
	if app.Kind == "" {
		app.Kind = protocol.AppNone // nothing shown yet
	}
	st := protocol.Status{
		AgentVersion: Version,
		App: protocol.AppStatus{Kind: app.Kind, Version: app.Version, Running: alive,
			Restarts1h: a.restartsLastHour()},
		Update:    protocol.UpdateStatus{State: "off"},
		LastError: a.LastError(),
	}
	if a.o.Update != nil {
		st.Update = a.o.Update()
	}
	if bt, err := a.o.BootTime(); err == nil {
		st.BootTime = bt
	} else {
		st.BootTime = a.started.Unix()
	}
	if mb, err := a.o.DiskFreeMB(); err == nil {
		st.DiskFreeMB = mb
	}
	if a.o.Panel != nil && a.o.Panel.Configured() {
		ps, err := a.o.Panel.Status(ctx)
		st.Panel = &protocol.PanelStatus{Power: ps.Power, Input: ps.Input, OK: err == nil}
		if err != nil {
			st.Panel.Power = "unknown"
		}
	}
	return st
}
