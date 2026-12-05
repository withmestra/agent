// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"time"
)

// updateJob is a release check running in the background, so a download that takes minutes stops neither the
// heartbeats nor the display schedule.
type updateJob struct {
	cancel    context.CancelFunc
	finished  chan struct{} // closed when the check ends; installed and err are set before
	installed bool
	err       error
}

// updaterOn reports whether there is an updater that can work.
func (a *Agent) updaterOn() bool { return a.o.Updater != nil && a.o.Updater.Enabled() }

// selfUpdate is the loop's part of self-update: it confirms a new build once it has proved itself, collects the
// result of a check that finished, and starts the next one when it is due. It sets a.fatal when the agent has
// to exit: ErrUpdated after an install, ErrUnhealthy when a new build failed to come up.
func (a *Agent) selfUpdate(ctx context.Context) {
	if !a.updaterOn() {
		return
	}
	now := a.now()
	if !a.confirmed && a.o.Updater.Pending() {
		a.confirmNew(ctx, now)
		return // an unconfirmed build does not look for the next one
	}
	if j := a.upd; j != nil {
		select {
		case <-j.finished:
			a.upd = nil
			switch {
			case j.installed:
				a.log.Info("a new version was installed; restarting")
				a.fatal = ErrUpdated
				return
			case j.err != nil:
				a.log.Warn("update check failed", "error", j.err)
				a.nextUpdate = now.Add(updateRetry)
			default:
				a.nextUpdate = now.Add(updateEvery)
			}
		default:
			return
		}
	}
	if a.updateNow || !now.Before(a.nextUpdate) {
		a.updateNow = false
		a.startUpdate(ctx)
	}
}

// confirmNew confirms the running build once the config has been fetched from the server and the app is on
// screen, both within healthWindow of the start; past that the build has failed.
func (a *Agent) confirmNew(ctx context.Context, now time.Time) {
	if a.fetchedOK && a.alive(ctx) {
		if err := a.o.Updater.ConfirmHealthy(); err != nil {
			a.log.Warn("could not record that the new version works", "error", err)
			return // tried again next time round; the launcher counts starts meanwhile
		}
		a.confirmed = true
		a.log.Info("the new version works", "version", Version)
		return
	}
	if !now.Before(a.started.Add(healthWindow)) {
		a.log.Error("the new version did not fetch its config and show the app in time", "version", Version)
		a.fatal = ErrUnhealthy
	}
}

func (a *Agent) startUpdate(ctx context.Context) {
	uctx, cancel := context.WithCancel(ctx)
	j := &updateJob{cancel: cancel, finished: make(chan struct{})}
	a.upd = j
	go func() {
		j.installed, j.err = a.o.Updater.Check(uctx)
		cancel()
		close(j.finished)
		a.wake()
	}()
}

// stopUpdate ends the check in progress and waits for it.
func (a *Agent) stopUpdate() {
	if j := a.upd; j != nil {
		j.cancel()
		<-j.finished
	}
}

// nextUpdateWake is when the loop must run again for self-update; zero when it has nothing to wait for.
func (a *Agent) nextUpdateWake(now time.Time) time.Time {
	if !a.updaterOn() {
		return time.Time{}
	}
	if !a.confirmed && a.o.Updater.Pending() {
		t, end := now.Add(healthPoll), a.started.Add(healthWindow)
		if end.Before(t) {
			t = end
		}
		return t
	}
	if a.upd != nil {
		return time.Time{} // its end wakes the loop
	}
	return a.nextUpdate
}
