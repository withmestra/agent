// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"withmestra.com/agent/device"
	"withmestra.com/agent/protocol"
	"withmestra.com/agent/state"
)

// The watchdog's rules and thresholds. They are written out in the README ("Keeping the app on screen"); change
// both together.
const (
	// WatchdogFile, in the state directory, holds the restarts and the last reboot the watchdog made.
	WatchdogFile = "watchdog.json"

	// DefaultWatchEvery is the time between checks.
	DefaultWatchEvery = 30 * time.Second
	// notAliveTicks is how many checks in a row must find the app not running before it is restarted.
	notAliveTicks = 2
	// rollbackRestarts restarts of one bundle version, within rollbackWindow, while it has not been marked
	// good, go back to the last good bundle.
	rollbackRestarts = 3
	rollbackWindow   = 10 * time.Minute
	// goodAfter is how long a bundle must be running without a gap before it is marked good.
	goodAfter = 10 * time.Minute
	// rebootRestarts restarts of one app within rebootWindow, with nothing to roll back to, reboot the machine,
	// but never twice within rebootEvery.
	rebootRestarts = 6
	rebootWindow   = 30 * time.Minute
	rebootEvery    = 60 * time.Minute
	// restartsKept bounds the persisted list.
	restartsKept = 64
)

// WatchedBundles is what the watchdog needs from the agent: which app is on screen, and the two ways it
// changes how a bundle is regarded. *Agent implements it.
type WatchedBundles interface {
	// CurrentApp is the app on screen.
	CurrentApp() protocol.App
	// MarkGood records that the bundle with this hash has run well; it becomes the one Rollback returns to.
	MarkGood(sha string) error
	// Rollback shows the last good bundle. It reports false, with no error, when there is none.
	Rollback(ctx context.Context) (bool, error)
}

// WatchdogOptions configure a Watchdog. Kiosk, Bundles, Ops and State are required.
type WatchdogOptions struct {
	Kiosk   Kiosk
	Bundles WatchedBundles
	Ops     device.Ops
	State   *state.Dir
	// Now is the clock. Default time.Now.
	Now func() time.Time
	// Every is the time between checks, used by whoever calls Tick. Default 30 s.
	Every time.Duration
	// OnRestart, when set, is called after each restart (the agent counts them for its status).
	OnRestart func()
	// Log receives what the watchdog does. Default: nowhere.
	Log *slog.Logger
}

// Watchdog keeps the app on screen with three plain rules, checked by Tick:
//
//  1. An app that is not running on two checks in a row is restarted.
//  2. A bundle that has been restarted 3 times within 10 minutes without ever being marked good is replaced by
//     the last good bundle. A bundle is marked good once it has been running for 10 minutes without a gap.
//  3. An app (a bundle with nothing to go back to, or a URL app) restarted 6 times within 30 minutes makes the
//     machine reboot, at most once an hour.
//
// It does nothing else: it does not look for causes. Showing another app, on purpose, starts counting afresh.
type Watchdog struct {
	o   WatchdogOptions
	now func() time.Time
	log *slog.Logger

	saved watchdogState

	// In memory only: the app being watched and how long it has been running.
	key       string
	notAlive  int
	aliveFrom time.Time
	marked    bool // the bundle on screen has been marked good
}

type watchdogState struct {
	Restarts   []restartRecord `json:"restarts,omitempty"`
	LastReboot *time.Time      `json:"last_reboot,omitempty"`
}

// restartRecord is one restart, kept against the app it happened to, so the count belongs to that version.
type restartRecord struct {
	App string    `json:"app"`
	At  time.Time `json:"at"`
}

// NewWatchdog returns a Watchdog, reading what an earlier run saved. A file that cannot be read is ignored: the
// counts start again from nothing.
func NewWatchdog(o WatchdogOptions) (*Watchdog, error) {
	switch {
	case o.Kiosk == nil:
		return nil, errors.New("watchdog: no kiosk")
	case o.Bundles == nil:
		return nil, errors.New("watchdog: no bundles")
	case o.Ops == nil:
		return nil, errors.New("watchdog: no device operations")
	case o.State == nil:
		return nil, errors.New("watchdog: no state directory")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Every <= 0 {
		o.Every = DefaultWatchEvery
	}
	if o.Log == nil {
		o.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	w := &Watchdog{o: o, now: o.Now, log: o.Log}
	if _, err := o.State.ReadJSON(WatchdogFile, &w.saved); err != nil {
		w.log.Warn("ignoring the watchdog file", "error", err)
		w.saved = watchdogState{}
	}
	return w, nil
}

// Every is the time between checks.
func (w *Watchdog) Every() time.Duration { return w.o.Every }

// appKey names the app being watched: a bundle by its hash, a URL app by its address.
func appKey(app protocol.App) string {
	switch app.Kind {
	case protocol.AppBundle:
		return "bundle:" + app.SHA256
	case protocol.AppURL:
		return "url:" + app.URL
	}
	return ""
}

func (w *Watchdog) save() error {
	return w.o.State.WriteJSON(WatchdogFile, w.saved)
}

// restartsWithin counts the restarts of key less than window ago. A record from the future (the clock was wrong
// when it was written, or has been set back since) does not count.
func (w *Watchdog) restartsWithin(key string, window time.Duration) int {
	now, n := w.now(), 0
	for _, r := range w.saved.Restarts {
		if r.App == key && !r.At.After(now) && now.Sub(r.At) < window {
			n++
		}
	}
	return n
}

// Tick makes one check. It returns an error when an action it took failed; the next check goes on regardless.
func (w *Watchdog) Tick(ctx context.Context) error {
	app := w.o.Bundles.CurrentApp()
	key := appKey(app)
	if key != w.key {
		// A different app is on screen: it was shown on purpose, which is not a crash.
		w.key, w.notAlive, w.aliveFrom, w.marked = key, 0, time.Time{}, false
	}
	if key == "" {
		return nil // nothing has been shown, so there is nothing to keep on screen
	}
	now := w.now()

	alive, err := w.o.Kiosk.Alive(ctx)
	if err != nil {
		w.log.Warn("could not tell whether the app is running", "error", err)
		alive = false
	}
	if alive {
		w.notAlive = 0
		if w.aliveFrom.IsZero() {
			w.aliveFrom = now
		}
		if app.Kind == protocol.AppBundle && !w.marked && now.Sub(w.aliveFrom) >= goodAfter {
			if err := w.o.Bundles.MarkGood(app.SHA256); err != nil {
				return fmt.Errorf("watchdog: mark the app good: %w", err)
			}
			w.marked = true
			w.log.Info("app marked good", "version", app.Version)
		}
		return nil
	}

	w.aliveFrom = time.Time{}
	w.notAlive++
	if w.notAlive < notAliveTicks {
		return nil
	}
	w.notAlive = 0
	return w.restart(ctx, app, key)
}

// restart restarts the app and then decides whether it has been restarted too often.
func (w *Watchdog) restart(ctx context.Context, app protocol.App, key string) error {
	now := w.now()
	w.log.Warn("app not running; restarting it", "kind", app.Kind, "version", app.Version)
	rerr := w.o.Kiosk.Restart(ctx)
	if w.o.OnRestart != nil {
		w.o.OnRestart()
	}
	// Records outside every window are dropped, and the list is bounded.
	kept := w.saved.Restarts[:0:0]
	for _, r := range w.saved.Restarts {
		if !r.At.After(now) && now.Sub(r.At) < max(rebootWindow, rollbackWindow) {
			kept = append(kept, r) // records from the future are dropped with the old ones
		}
	}
	kept = append(kept, restartRecord{App: key, At: now})
	if len(kept) > restartsKept {
		kept = kept[len(kept)-restartsKept:]
	}
	w.saved.Restarts = kept
	serr := w.save()
	errs := []error{}
	if rerr != nil {
		errs = append(errs, fmt.Errorf("watchdog: restart the app: %w", rerr))
	}
	if serr != nil {
		errs = append(errs, fmt.Errorf("watchdog: save: %w", serr))
	}

	if app.Kind == protocol.AppBundle && !w.marked && w.restartsWithin(key, rollbackWindow) >= rollbackRestarts {
		ok, err := w.o.Bundles.Rollback(ctx)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("watchdog: roll back: %w", err))
		case ok:
			w.log.Warn("rolled back to the last good app", "from", app.Version)
			// What is on screen now is a bundle that was good, and the check starts afresh for it.
			w.key, w.notAlive, w.aliveFrom, w.marked = "", 0, time.Time{}, false
			return errors.Join(errs...)
		}
	}
	if w.restartsWithin(key, rebootWindow) >= rebootRestarts {
		if err := w.reboot(ctx, now); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// reboot restarts the machine unless it did so less than an hour ago. The time is written down before the
// reboot, so it holds after the machine is back.
func (w *Watchdog) reboot(ctx context.Context, now time.Time) error {
	if last := w.saved.LastReboot; last != nil && now.Sub(*last) < rebootEvery && !last.After(now.Add(rebootEvery)) {
		return nil
	}
	prev := w.saved.LastReboot
	w.saved.LastReboot = &now
	if err := w.save(); err != nil {
		w.saved.LastReboot = prev
		return fmt.Errorf("watchdog: save before rebooting: %w", err)
	}
	w.log.Warn("the app keeps failing; rebooting the machine")
	if err := w.o.Ops.Reboot(ctx); err != nil {
		w.saved.LastReboot = prev
		_ = w.save() // it did not reboot, so a later check may try again
		return fmt.Errorf("watchdog: reboot: %w", err)
	}
	return nil
}
