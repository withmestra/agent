// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"withmestra.com/agent/client"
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

// confirmNew confirms the running build once a config fetch has worked in this run (a 304 counts) and the app
// is on screen. A build that is only offline is not failing: it stays pending and keeps running until the
// network returns. The browser only has to have been up once in this run: a slow cold start is not a failure,
// and a later death is the watchdog's business. Past healthWindow the build has failed when the browser never
// came up, or when the last config fetch or heartbeat failed for a reason that is not the network, TLS or the
// server's health (5xx, 408, 429): a refused config or heartbeat reply, or a 4xx such as a 401 signature or
// a 400; the launcher then counts the start.
func (a *Agent) confirmNew(ctx context.Context, now time.Time) {
	if a.alive(ctx) { // an error from the check counts as not alive for this sample only
		a.everAlive = true
	}
	// A refused reply waits for the next one: right after a key rotation it is expected once.
	if a.fetchedOK && a.everAlive && !a.beatBad && a.replyRefusals == 0 {
		if err := a.o.Updater.ConfirmHealthy(); err != nil {
			a.log.Warn("could not record that the new version works", "error", err)
			return // tried again next time round; the launcher counts starts meanwhile
		}
		a.confirmed = true
		a.log.Info("the new version works", "version", Version)
		return
	}
	if (!a.everAlive || a.fetchBad || a.beatBad) && !now.Before(a.started.Add(healthWindow)) {
		a.log.Error("the new version did not come up", "version", Version, "kiosk_ever_alive", a.everAlive,
			"config_fetch_failing", a.fetchBad, "heartbeat_failing", a.beatBad)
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
		end := a.started.Add(healthWindow)
		if !now.Before(end) {
			return time.Time{} // heartbeats wake the loop from here on
		}
		t := now.Add(healthPoll)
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

// networkError reports whether err is the network failing (no route, refused, timed out, cut off), a TLS
// failure (a device with no battery clock sees "certificate not yet valid" until it has the time), or the
// server being unwell (5xx, 429, 408), rather than the server or the device refusing something. None of
// them says anything against a new build.
func networkError(err error) bool {
	var se *client.StatusError
	if errors.As(err, &se) {
		return se.Temporary()
	}
	var (
		inv  x509.CertificateInvalidError
		auth x509.UnknownAuthorityError
		host x509.HostnameError
		ver  *tls.CertificateVerificationError
		rec  tls.RecordHeaderError
		alrt tls.AlertError
	)
	if errors.As(err, &inv) || errors.As(err, &auth) || errors.As(err, &host) || errors.As(err, &ver) ||
		errors.As(err, &rec) || errors.As(err, &alrt) || strings.Contains(err.Error(), "tls: ") {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)
}
