// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/ed25519"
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
	"withmestra.com/agent/store"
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
	// ResetProfile closes the browser and erases its profile (cookies, storage, cache), for a device that is
	// reset or removed. The next Show starts it afresh.
	ResetProfile(ctx context.Context) error
}

const (
	// unknownDeviceBackoff is the least time between requests once the server has said it does not know the
	// device. The answer is unsigned, so the device keeps its identity and keeps asking.
	unknownDeviceBackoff = 60 * time.Second
	// resyncEvery is how many heartbeats pass before the config is fetched again even though the server's
	// config_etag matches. A conditional fetch is cheap, and it is how a removal that changes no etag is found.
	resyncEvery = 10
	seenMax     = 256
	// commandBudget is how long one round may spend running commands. Commands left over wait for the next
	// round, so a run of slow commands cannot stop the heartbeats for long.
	commandBudget = 5 * time.Minute
	backlogMax    = 64
	// installBackoffFirst and installBackoffMax bound the wait before an install that failed is tried again; the
	// wait doubles with each failure of the same bundle.
	installBackoffFirst = 30 * time.Second
	installBackoffMax   = time.Hour
	versionHashLen      = 12
	errorMax            = 512
)

// Updater replaces the agent with a newer signed build (package update). The agent asks it to check for a
// release now and then, and tells it when the running build has proved itself.
type Updater interface {
	// Enabled reports whether Check can do anything; a build without release keys cannot.
	Enabled() bool
	// Check installs a newer release if there is one and reports whether it did.
	Check(ctx context.Context) (installed bool, err error)
	// Pending reports whether the running build is an update that has not confirmed itself.
	Pending() bool
	// ConfirmHealthy records that the running build works.
	ConfirmHealthy() error
	// Status is the update state for the heartbeat.
	Status() protocol.UpdateStatus
}

var (
	// ErrUpdated is returned by Run when a new build was installed: the agent should exit with code 75 so the
	// service manager starts it again through the launcher.
	ErrUpdated = errors.New("agent: a new version was installed; restarting into it")
	// ErrUnhealthy is returned by Run when a build that is an unconfirmed update could not fetch its config and
	// show the app in time. Exiting lets the launcher count the start and, after a few, go back.
	ErrUnhealthy = errors.New("agent: the new version did not become healthy in time")
)

const (
	// updateEvery is the time between checks for a release; updateRetry the wait after a check failed.
	// updateFirst is the wait before the first check after start.
	updateEvery = 6 * time.Hour
	updateRetry = 15 * time.Minute
	updateFirst = 5 * time.Minute
	// healthWindow is how long a new version has, from its start, to fetch the config and have the app on
	// screen before it counts as having failed. healthPoll is how often it looks meanwhile.
	healthWindow = 120 * time.Second
	healthPoll   = 5 * time.Second
)

// Options configure an Agent. Client, State, Local, Ops and Kiosk are required.
type Options struct {
	// Client talks to the server as the paired device.
	Client *client.Client
	// State is the state directory the pairing and config are stored in.
	State *state.Dir
	// Bundles installs bundle apps. Without it a bundle app cannot be shown.
	Bundles *appbundle.Store
	// Cache is the media cache the local device API serves. The agent does not read it; it wipes it when the
	// server removes the device.
	Cache *cache.Cache
	// Store is the app's key-value store the local device API serves. The agent wipes it when the server
	// removes the device.
	Store *store.Store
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
	// WatchEvery is the time between the watchdog's checks (see Watchdog). Default 30 seconds.
	WatchEvery time.Duration
	// DiskFreeMB reports free space for the status. Default: the file system holding the state directory.
	DiskFreeMB func() (int64, error)
	// BootTime reports when the machine booted, unix seconds. Default: the system's uptime, or the time the
	// agent started where that is not available.
	BootTime func() (int64, error)
	// Update reports the self-update state for the status. Default: the Updater's, or {"state": "off"}.
	Update func() protocol.UpdateStatus
	// Updater, when set and enabled, checks for new agent builds and confirms the running one.
	Updater Updater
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

	// appMu guards the app fields below (want, haveWant, origin) and
	// serialises showing an app: applyApp (on the loop's goroutine) and Rollback (the watchdog's). It is held
	// across a bundle download, so it is kept apart from mu, which the status readers take.
	appMu  sync.Mutex
	inst   *installJob // the bundle install in progress, if any
	fail   installFail // the bundle whose install last failed
	runCtx context.Context

	wakeMu sync.Mutex
	wakeFn context.CancelFunc // ends the loop's current sleep

	backlog []protocol.Command // commands the round's time budget left for the next round

	// Loop state: touched only by Run's goroutine, except the app fields guarded by appMu.
	cfg       protocol.Config
	haveCfg   bool
	sched     *Schedule
	schedOn   *bool // the display state the schedule last set
	volWant   *int
	volDone   bool
	want      protocol.App
	haveWant  bool
	origin    string // the app origin handed to the local server
	nextBeat  time.Time
	dog       *Watchdog
	nextWatch time.Time
	wait      time.Duration
	beats     int
	unknown   bool
	fatal     error
	seen      map[string]protocol.CommandResult
	seenOrder []string

	// Self-update (Run's goroutine only, except upd's own fields).
	upd        *updateJob
	nextUpdate time.Time
	updateNow  bool // a command asked for a check
	fetchedOK  bool // the config was fetched from the server in this run
	fetchBad   bool // the last config fetch failed for a reason other than the network
	beatBad    bool // the last heartbeat failed for a reason other than the network (refused, or its reply was)
	// replyRefusals counts heartbeat replies refused in a row. One refusal is expected right after the server
	// rotates its keys (the reply is signed with keys the device has not taken yet, and the config fetch that
	// follows takes them), so only a second one in a row makes beatBad.
	replyRefusals int
	confirmed     bool
	everAlive     bool // the kiosk was alive at some check in this run (see confirmNew)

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
	if o.Update == nil && o.Updater != nil {
		o.Update = o.Updater.Status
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
	dog, err := NewWatchdog(WatchdogOptions{Kiosk: o.Kiosk, Bundles: a, Ops: o.Ops, State: o.State, Now: o.Now,
		Every: o.WatchEvery, OnRestart: a.NoteRestart})
	if err != nil {
		return nil, err
	}
	a.dog = dog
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
// watches the app. It reports false, with no error, when there is no earlier good bundle. The bundle that was
// rolled back is not installed again, even after a restart, until the config names a different app (the bundle
// store keeps the record). It is safe to call while Run is running.
func (a *Agent) Rollback(ctx context.Context) (bool, error) {
	if a.o.Bundles == nil {
		return false, errors.New("agent: no bundle store")
	}
	a.appMu.Lock()
	defer a.appMu.Unlock()
	// An install still running could switch the current bundle after the rollback has: end it first.
	if j := a.inst; j != nil {
		a.cancelInstallLocked()
		<-j.finished
	}
	ok, err := a.o.Bundles.Rollback()
	if err != nil || !ok {
		return false, err
	}
	a.origin = ""
	a.o.Local.SetAppOrigin("")
	dir, version := a.o.Bundles.Current()
	sha := filepath.Base(dir)
	back := protocol.App{Kind: protocol.AppBundle, SHA256: sha, Version: version}
	if err := a.o.Kiosk.Show(ctx, a.bundleURL(back)); err != nil {
		return true, fmt.Errorf("agent: show the previous app: %w", err)
	}
	a.mu.Lock()
	a.applied = back
	a.mu.Unlock()
	return true, nil
}

// MarkGood records that the bundle with this hash has run well, for the code that watches the app (the
// watchdog is the only place that decides it). It does nothing when that bundle is no longer the one on screen:
// a bundle that was replaced in the meantime has not earned it.
func (a *Agent) MarkGood(sha string) error {
	if a.o.Bundles == nil {
		return errors.New("agent: no bundle store")
	}
	a.appMu.Lock()
	defer a.appMu.Unlock()
	if app := a.CurrentApp(); app.Kind != protocol.AppBundle || app.SHA256 != sha {
		return nil
	}
	return a.o.Bundles.MarkGood(sha)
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
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	a.appMu.Lock()
	a.runCtx = ctx
	a.appMu.Unlock()
	defer a.stopInstall() // an install must not outlive Run
	defer a.stopUpdate()  // nor an update check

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
	a.nextWatch = a.now().Add(a.dog.Every())
	a.nextUpdate = a.started.Add(updateFirst)

	for {
		now := a.now()
		if !now.Before(a.nextBeat) {
			a.beat(ctx)
			if a.fatal != nil {
				return a.fatal
			}
		}
		a.applyApp(ctx) // picks up an install that finished, and retries one that failed once its wait is over
		a.watch(ctx)
		a.applyVolume(ctx)
		a.applySchedule(ctx)
		a.selfUpdate(ctx)
		if a.fatal != nil {
			return a.fatal
		}

		now = a.now()
		if a.nextBeat.Sub(now) > a.wait {
			a.nextBeat = now.Add(a.wait) // the clock went back; do not wait out the difference
		}
		wake := a.nextBeat
		if a.nextWatch.Sub(now) > a.dog.Every() {
			a.nextWatch = now.Add(a.dog.Every()) // the clock went back
		}
		if a.nextWatch.Before(wake) {
			wake = a.nextWatch
		}
		if t := a.nextUpdateWake(now); !t.IsZero() && t.Before(wake) {
			wake = t
		}
		if t := a.sched.Next(now); !t.IsZero() && t.Before(wake) {
			wake = t
		}
		sctx, wakeUp := context.WithCancel(ctx)
		a.setWake(wakeUp)
		if a.installReady() {
			wakeUp() // it finished since applyApp looked
		}
		err := a.o.Sleep(sctx, max(wake.Sub(now), 0))
		a.setWake(nil)
		woken := sctx.Err() != nil
		wakeUp()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !woken {
				return err
			}
		}
	}
}

// watch makes the watchdog's check when it is due.
func (a *Agent) watch(ctx context.Context) {
	now := a.now()
	if now.Before(a.nextWatch) {
		return
	}
	a.nextWatch = now.Add(a.dog.Every())
	if err := a.dog.Tick(ctx); err != nil && ctx.Err() == nil {
		a.log.Warn("watchdog", "error", err)
	}
}

func (a *Agent) setWake(f context.CancelFunc) {
	a.wakeMu.Lock()
	a.wakeFn = f
	a.wakeMu.Unlock()
}

// wake ends the loop's sleep early.
func (a *Agent) wake() {
	a.wakeMu.Lock()
	f := a.wakeFn
	a.wakeMu.Unlock()
	if f != nil {
		f()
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

	signed, err := a.o.Client.Heartbeat(ctx, st)
	var reply protocol.HeartbeatReply
	refused := false
	if err == nil {
		reply, err = a.openReply(signed)
		refused = err != nil
	}
	switch {
	case refused:
		// Not signed by a pinned key, or not an answer to this heartbeat: nothing in it is used, and nothing is
		// erased. A config fetch is signed on its own, and it is how a device that has just taken new server
		// keys lets the server know, so the server starts signing replies with them.
		a.setErr("server", err)
		a.replyRefusals++
		a.beatBad = a.replyRefusals >= 2
		a.syncConfig(ctx)
	case errors.Is(err, client.ErrUnknownDevice):
		a.replyRefusals = 0
		a.markUnknown()
		a.syncConfig(ctx) // a signed removal, if there is one, is found here
	case err != nil:
		a.replyRefusals = 0
		a.log.Warn("heartbeat failed", "error", err)
		a.beatBad = !networkError(err)
	default:
		a.clearErr("server")
		a.replyRefusals = 0
		a.beatBad = false
		a.beats++
		a.handleCommands(ctx, reply)
		// A build waiting to confirm itself needs one successful config fetch in this run even when the
		// server's etag matches the stored one (it does, right after an update), so it fetches until one works.
		needFetch := !a.fetchedOK && a.updaterOn() && a.o.Updater.Pending()
		if a.fatal == nil && (needFetch || reply.ConfigETag != a.storedETag() || a.beats%resyncEvery == 0) {
			a.syncConfig(ctx)
		}
	}
	if a.fatal != nil {
		return
	}
	a.applyApp(ctx)

	a.wait = a.interval()
	if a.unknown {
		a.wait = max(a.wait, unknownDeviceBackoff)
	}
	a.nextBeat = now.Add(a.wait)
}

// openReply verifies a heartbeat reply against the pinned server keys and checks it names this device and the
// timestamp the heartbeat was signed with.
func (a *Agent) openReply(signed client.HeartbeatReply) (protocol.HeartbeatReply, error) {
	p, ok, err := LoadPairing(a.o.State)
	if err == nil && !ok {
		err = ErrNotPaired
	}
	var keys []ed25519.PublicKey
	if err == nil {
		keys, err = parseKeys(p.ServerKeys)
	}
	var reply protocol.HeartbeatReply
	if err == nil {
		reply, err = protocol.OpenCommands(signed.Envelope, keys, p.DeviceID, signed.TS)
	}
	if err != nil {
		return protocol.HeartbeatReply{}, fmt.Errorf("heartbeat reply refused: %w", err)
	}
	return reply, nil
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
		a.log.Warn("the server removed this device; erasing the pairing and the previous operator's data")
		a.stopInstall() // nothing may write to the state directory once it is erased
		a.stopUpdate()
		if werr := a.wipe(ctx); werr != nil {
			a.log.Error("wipe failed", "error", werr)
		}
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
		a.fetchBad = !networkError(err)
	case !changed:
		a.fetchedOK, a.fetchBad = true, false
	default:
		a.fetchedOK, a.fetchBad = true, false
		a.log.Info("config changed", "seq", cfg.Seq)
		a.applyConfig(ctx, cfg)
	}
	return err
}

// wipe erases what the previous operator left on the device: the browser profile, the installed bundles, the
// media cache and the app's store. Reset then removes the identity and the files left on disk.
func (a *Agent) wipe(ctx context.Context) error {
	var errs []error
	if err := a.o.Kiosk.ResetProfile(ctx); err != nil {
		errs = append(errs, fmt.Errorf("browser profile: %w", err))
	}
	if a.o.Bundles != nil {
		if err := a.o.Bundles.Wipe(); err != nil {
			errs = append(errs, err)
		}
	}
	if a.o.Cache != nil {
		if err := a.o.Cache.Wipe(); err != nil {
			errs = append(errs, err)
		}
	}
	if a.o.Store != nil {
		if err := a.o.Store.Wipe(); err != nil {
			errs = append(errs, err)
		}
	}
	a.o.Local.SetAppOrigin("")
	a.mu.Lock()
	a.applied = protocol.App{}
	a.mu.Unlock()
	return errors.Join(errs...)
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

// installJob is a bundle install running in the background, so a download that takes minutes stops neither
// the heartbeats nor the display schedule.
type installJob struct {
	app      protocol.App
	cancel   context.CancelFunc
	finished chan struct{} // closed when the install ends; err is set before
	err      error
}

// installFail remembers the bundle whose install last failed and when to try again.
type installFail struct {
	key     string // the bundle's hash and address: another address for the same hash is a fresh start
	n       int
	retryAt time.Time
}

func (a *Agent) installReady() bool {
	a.appMu.Lock()
	j := a.inst
	a.appMu.Unlock()
	if j == nil {
		return false
	}
	select {
	case <-j.finished:
		return true
	default:
		return false
	}
}

// cancelInstallLocked abandons the install in progress. Its result is dropped.
func (a *Agent) cancelInstallLocked() {
	if a.inst != nil {
		a.inst.cancel()
		a.inst = nil
		a.clearErr("app")
	}
}

// stopInstall cancels the install in progress and waits for it to end.
func (a *Agent) stopInstall() {
	a.appMu.Lock()
	j := a.inst
	a.cancelInstallLocked()
	a.appMu.Unlock()
	if j != nil {
		<-j.finished
	}
}

// startInstallLocked begins installing app in the background.
func (a *Agent) startInstallLocked(app protocol.App) {
	ictx, cancel := context.WithCancel(a.runCtx)
	j := &installJob{app: app, cancel: cancel, finished: make(chan struct{})}
	a.inst = j
	a.setErr("app", fmt.Errorf("installing app %s", app.Version))
	go func() {
		_, j.err = a.o.Bundles.Install(ictx, app)
		cancel()
		close(j.finished)
		a.wake()
	}()
}

// bundleURL is the address that shows the installed bundle. The query carries the start of the bundle's hash, so
// every version is a different address and showing it always loads the new files.
func (a *Agent) bundleURL(app protocol.App) string {
	u := a.o.Local.AppURL(app)
	if u == "" || app.SHA256 == "" {
		return u
	}
	base, frag, _ := strings.Cut(u, "#")
	base += "?v=" + app.SHA256[:min(versionHashLen, len(app.SHA256))]
	if frag != "" {
		base += "#" + frag
	}
	return base
}

// applyAppLocked is applyApp with appMu held. The old app stays on screen until the new one is ready: a bundle
// is installed in the background first, and a failure leaves everything as it was and is tried again after a
// wait that grows with each failure. It reports whether it showed a new app.
func (a *Agent) applyAppLocked(ctx context.Context) (switched bool) {
	a.mu.Lock()
	applied := a.applied
	a.mu.Unlock()
	if a.haveWant && sameApp(a.want, applied) && applied.Kind != "" {
		a.cancelInstallLocked()
		a.clearErr("app")
	}
	rolledBack := a.haveWant && a.isRolledBack(a.want)
	if a.inst != nil && (!a.haveWant || !sameApp(a.inst.app, a.want) || rolledBack) {
		a.cancelInstallLocked() // the config moved on; a finished install nobody will use must not keep waking the loop
	}
	if rolledBack {
		return a.showRolledBackLocked(ctx, applied)
	}
	if !a.haveWant || (applied.Kind != "" && sameApp(a.want, applied)) {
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
		key := app.SHA256 + " " + app.URL
		if a.fail.key != key {
			a.fail = installFail{} // another bundle, or the same one from another address: start over
		}
		if a.inst == nil {
			if dir, _ := a.o.Bundles.Current(); filepath.Base(dir) == app.SHA256 {
				// Already on disk (a restart): switching to it needs no download, so do it now and show it
				// at once, even with no network.
				if _, err := a.o.Bundles.Install(ctx, app); err != nil {
					a.setErr("app", fmt.Errorf("install app: %w", err))
					return false
				}
			} else if a.now().Before(a.fail.retryAt) {
				return false
			} else {
				if a.fatal == nil {
					a.startInstallLocked(app)
				}
				return false
			}
		} else {
			select {
			case <-a.inst.finished:
			default:
				return false // still installing
			}
			j := a.inst
			a.inst = nil
			if j.err != nil {
				if a.runCtx.Err() != nil {
					return false // Run is ending
				}
				a.fail.n++
				a.fail.key = key
				wait := min(installBackoffFirst<<min(a.fail.n-1, 20), installBackoffMax)
				a.fail.retryAt = a.now().Add(wait)
				a.setErr("app", fmt.Errorf("install app %s: %w; trying again in %v", app.Version, j.err, wait))
				return false
			}
			a.fail = installFail{}
		}
		target = a.bundleURL(app)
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
	if app.Kind != protocol.AppBundle && a.o.Bundles != nil {
		// The config named another app: a bundle rolled back before may be tried again if it is named again.
		if err := a.o.Bundles.ForgetRolledBack(); err != nil {
			a.log.Warn("could not clear the rolled-back bundle", "error", err)
		}
	}
	a.log.Info("showing app", "kind", app.Kind, "version", app.Version)
	return true
}

// isRolledBack reports whether app is the bundle the watchdog last rolled back from, which is not installed or
// shown again until the config names a different app.
func (a *Agent) isRolledBack(app protocol.App) bool {
	return app.Kind == protocol.AppBundle && a.o.Bundles != nil && app.SHA256 != "" && a.o.Bundles.RolledBack() == app.SHA256
}

// showRolledBackLocked handles a config that still names a bundle that was rolled back. The bundle on screen
// stays; when nothing is on screen yet (the agent has just started), the current bundle (the last good one)
// is shown. The status says why the config's bundle is not running.
func (a *Agent) showRolledBackLocked(ctx context.Context, applied protocol.App) bool {
	a.setErr("app", fmt.Errorf("app %s kept failing and was rolled back; showing the last good bundle until the config names another app", a.want.Version))
	if applied.Kind != "" {
		return false
	}
	dir, version := a.o.Bundles.Current()
	if dir == "" {
		return false
	}
	back := protocol.App{Kind: protocol.AppBundle, SHA256: filepath.Base(dir), Version: version}
	target := a.bundleURL(back)
	if target == "" {
		return false
	}
	a.o.Local.SetAppOrigin("")
	a.origin = ""
	if err := a.o.Kiosk.Show(ctx, target); err != nil {
		a.setErr("app", fmt.Errorf("show the last good bundle: %w", err))
		return false
	}
	a.mu.Lock()
	a.applied = back
	a.mu.Unlock()
	a.log.Info("showing the last good bundle", "version", version)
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
