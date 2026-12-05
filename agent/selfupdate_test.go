// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"withmestra.com/agent/client"
	"withmestra.com/agent/protocol"
)

// fakeUpdater is an Updater whose answers the test sets.
type fakeUpdater struct {
	enabled   bool
	pending   atomic.Bool
	installed bool
	err       error
	status    protocol.UpdateStatus

	checks   atomic.Int32
	confirms atomic.Int32
}

func (f *fakeUpdater) Enabled() bool { return f.enabled }
func (f *fakeUpdater) Check(context.Context) (bool, error) {
	f.checks.Add(1)
	return f.installed, f.err
}
func (f *fakeUpdater) Pending() bool { return f.pending.Load() }
func (f *fakeUpdater) ConfirmHealthy() error {
	f.confirms.Add(1)
	f.pending.Store(false)
	return nil
}
func (f *fakeUpdater) Status() protocol.UpdateStatus { return f.status }

// settle waits for the update check in flight, so the next round sees its result: a real loop is woken by it.
func settle(a *Agent) {
	if j := a.upd; j != nil {
		<-j.finished
	}
}

func updaterRig(t *testing.T, f *fakeUpdater) (*loopRig, *Agent) {
	t.Helper()
	r := newLoopRig(t)
	r.set(protocol.App{Kind: protocol.AppURL, URL: "https://example.com/"}, protocol.Settings{HeartbeatS: 60})
	return r, r.newAgent(func(o *Options) { o.Updater = f })
}

func TestInstalledUpdateEndsRunWithErrUpdated(t *testing.T) {
	t.Parallel()
	f := &fakeUpdater{enabled: true, installed: true}
	r, a := updaterRig(t, f)
	start := r.clock.Now()
	err := r.run(a, 100, func(int) { settle(a) })
	if !errors.Is(err, ErrUpdated) {
		t.Fatalf("Run = %v, want ErrUpdated", err)
	}
	if f.checks.Load() != 1 {
		t.Errorf("%d checks", f.checks.Load())
	}
	if d := r.clock.Now().Sub(start); d < updateFirst {
		t.Errorf("first check after %v, want at least %v", d, updateFirst)
	}
}

func TestChecksAreScheduledAndFailuresRetriedSooner(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		err    error
		gap    time.Duration
		checks int32
	}{
		"nothing new": {nil, updateEvery, 3},
		"failed":      {errors.New("no network"), updateRetry, 5},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &fakeUpdater{enabled: true, err: c.err}
			r, a := updaterRig(t, f)
			// Run until the clock has passed the horizon that fits the expected number of checks. A check's
			// result is collected on the round after it, one heartbeat (a minute) later.
			horizon := updateFirst + time.Duration(c.checks-1)*(c.gap+time.Minute) + 30*time.Second
			start := r.clock.Now()
			var err error
			func() {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				a.o.Sleep = func(sctx context.Context, d time.Duration) error {
					settle(a)
					r.clock.Add(d)
					if r.clock.Now().Sub(start) > horizon {
						cancel()
						return ctx.Err()
					}
					return nil
				}
				err = a.Run(ctx)
			}()
			expectCanceled(t, err)
			if got := f.checks.Load(); got != c.checks {
				t.Errorf("%d checks in %v, want %d", got, horizon, c.checks)
			}
		})
	}
}

func TestRefetchCommandChecksForAnUpdateNow(t *testing.T) {
	t.Parallel()
	f := &fakeUpdater{enabled: true}
	r, a := updaterRig(t, f)
	r.queue("refetch", "")
	start := r.clock.Now()
	expectCanceled(t, r.run(a, 2, func(int) { settle(a) }))
	if f.checks.Load() != 1 || r.clock.Now().Sub(start) >= updateFirst {
		t.Errorf("%d checks after %v", f.checks.Load(), r.clock.Now().Sub(start))
	}
}

func TestDisabledUpdaterIsNeverAsked(t *testing.T) {
	t.Parallel()
	f := &fakeUpdater{enabled: false, status: protocol.UpdateStatus{State: "off"}}
	r, a := updaterRig(t, f)
	r.queue("refetch", "")
	expectCanceled(t, r.run(a, 3*int(updateFirst/time.Minute), nil))
	if f.checks.Load() != 0 {
		t.Errorf("%d checks", f.checks.Load())
	}
	if st := r.status().Update; st.State != "off" {
		t.Errorf("update status = %+v", st)
	}
}

func TestStatusShowsTheUpdatersState(t *testing.T) {
	t.Parallel()
	f := &fakeUpdater{enabled: true, status: protocol.UpdateStatus{State: "downloading", Version: "1.2.3"}}
	r, a := updaterRig(t, f)
	expectCanceled(t, r.run(a, 1, nil))
	if st := r.status().Update; st != f.status {
		t.Errorf("update status = %+v", st)
	}
}

func TestNewVersionConfirmsAfterConfigAndApp(t *testing.T) {
	t.Parallel()
	f := &fakeUpdater{enabled: true}
	f.pending.Store(true)
	r, a := updaterRig(t, f)
	expectCanceled(t, r.run(a, 3, nil))
	if f.confirms.Load() != 1 {
		t.Fatalf("%d confirmations, want 1", f.confirms.Load())
	}
	if f.checks.Load() != 0 {
		t.Error("looked for another update before confirming")
	}
}

func TestNewVersionWithADeadKioskIsNotConfirmedAndFailsAfterTheWindow(t *testing.T) {
	t.Parallel()
	f := &fakeUpdater{enabled: true}
	f.pending.Store(true)
	r, a := updaterRig(t, f)
	r.kiosk.dead = true
	start := r.clock.Now()
	err := r.run(a, 1000, nil)
	if !errors.Is(err, ErrUnhealthy) {
		t.Fatalf("Run = %v, want ErrUnhealthy", err)
	}
	if d := r.clock.Now().Sub(start); d != healthWindow {
		t.Errorf("failed after %v, want %v", d, healthWindow)
	}
	if f.confirms.Load() != 0 || f.checks.Load() != 0 {
		t.Errorf("confirms %d, checks %d", f.confirms.Load(), f.checks.Load())
	}
}

// Right after an update the server's etag matches the stored config: the new build must still fetch once.
func TestNewVersionConfirmsFromAStoredConfigWithAMatchingETag(t *testing.T) {
	t.Parallel()
	f := &fakeUpdater{enabled: true}
	r, a := updaterRig(t, f)
	expectCanceled(t, r.run(a, 2, nil)) // an earlier run stored the config
	f.pending.Store(true)
	b := r.newAgent(func(o *Options) { o.Updater = f })
	expectCanceled(t, r.run(b, 3, nil))
	if f.confirms.Load() != 1 {
		t.Fatalf("%d confirmations, want 1", f.confirms.Load())
	}
}

// A new build that is up but offline is not failing: it stays pending, however long, and confirms when the
// network is back.
func TestOfflineNewVersionStaysPendingUntilTheNetworkReturns(t *testing.T) {
	t.Parallel()
	f := &fakeUpdater{enabled: true}
	r, a := updaterRig(t, f)
	expectCanceled(t, r.run(a, 2, nil))
	f.pending.Store(true)
	r.down.Store(true)
	b := r.newAgent(func(o *Options) { o.Updater = f })
	start := r.clock.Now()
	err := r.run(b, 400, func(n int) {
		if n == 399 {
			r.down.Store(false) // back on the last rounds
		}
	})
	expectCanceled(t, err)
	if r.clock.Now().Sub(start) < 10*healthWindow {
		t.Fatalf("only %v passed offline", r.clock.Now().Sub(start))
	}
	if f.confirms.Load() != 1 {
		t.Errorf("%d confirmations after the network returned, want 1", f.confirms.Load())
	}
	if f.checks.Load() != 0 {
		t.Error("looked for another update while pending")
	}
}

func TestPendingStatusOtherThanThisRunIsIgnored(t *testing.T) {
	t.Parallel()
	// Pending reports false for a build that is not the pending one, so nothing is confirmed or failed.
	f := &fakeUpdater{enabled: true}
	r, a := updaterRig(t, f)
	r.kiosk.dead = true
	expectCanceled(t, r.run(a, 300, nil))
	if f.confirms.Load() != 0 {
		t.Error("confirmed")
	}
}

func TestOfflineNewVersionWithADeadKioskFails(t *testing.T) {
	t.Parallel()
	f := &fakeUpdater{enabled: true}
	r, a := updaterRig(t, f)
	expectCanceled(t, r.run(a, 2, nil))
	f.pending.Store(true)
	r.down.Store(true)
	r.kiosk.dead = true
	b := r.newAgent(func(o *Options) { o.Updater = f })
	start := r.clock.Now()
	if err := r.run(b, 1000, nil); !errors.Is(err, ErrUnhealthy) {
		t.Fatalf("Run = %v, want ErrUnhealthy", err)
	}
	if d := r.clock.Now().Sub(start); d != healthWindow {
		t.Errorf("failed after %v, want %v", d, healthWindow)
	}
}

func TestNewVersionWhoseConfigFetchKeepsBeingRefusedFailsAfterTheWindow(t *testing.T) {
	t.Parallel()
	f := &fakeUpdater{enabled: true}
	r, a := updaterRig(t, f)
	expectCanceled(t, r.run(a, 2, nil))
	f.pending.Store(true)
	r.configStatus.Store(403)
	b := r.newAgent(func(o *Options) { o.Updater = f })
	start := r.clock.Now()
	if err := r.run(b, 1000, nil); !errors.Is(err, ErrUnhealthy) {
		t.Fatalf("Run = %v, want ErrUnhealthy", err)
	}
	if d := r.clock.Now().Sub(start); d < healthWindow {
		t.Errorf("failed after %v, before the window", d)
	}
	if f.confirms.Load() != 0 {
		t.Error("confirmed")
	}
}

// A heartbeat the server refuses for a reason that is not the network or its own health (a bad signature, a
// status it cannot read) fails the new build, as a refused config fetch does.
func TestNewVersionWhoseHeartbeatIsRefusedFailsAfterTheWindow(t *testing.T) {
	t.Parallel()
	for _, status := range []int32{400, 401} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			t.Parallel()
			f := &fakeUpdater{enabled: true}
			r, a := updaterRig(t, f)
			expectCanceled(t, r.run(a, 2, nil))
			f.pending.Store(true)
			r.beatStatus.Store(status)
			b := r.newAgent(func(o *Options) { o.Updater = f })
			start := r.clock.Now()
			if err := r.run(b, 1000, nil); !errors.Is(err, ErrUnhealthy) {
				t.Fatalf("Run = %v, want ErrUnhealthy", err)
			}
			if d := r.clock.Now().Sub(start); d < healthWindow {
				t.Errorf("failed after %v, before the window", d)
			}
			if f.confirms.Load() != 0 {
				t.Error("confirmed")
			}
		})
	}
}

// A new build whose heartbeat replies it refuses (it cannot verify them) is not confirmed either.
func TestNewVersionThatRefusesItsHeartbeatRepliesFails(t *testing.T) {
	t.Parallel()
	f := &fakeUpdater{enabled: true}
	r, a := updaterRig(t, f)
	expectCanceled(t, r.run(a, 2, nil))
	f.pending.Store(true)
	_, otherKey, _ := ed25519.GenerateKey(nil)
	reply := `{"commands":[],"config_etag":""}`
	r.override.Store(&reply)
	r.replyKey.Store(&otherKey)
	b := r.newAgent(func(o *Options) { o.Updater = f })
	if err := r.run(b, 1000, nil); !errors.Is(err, ErrUnhealthy) {
		t.Fatalf("Run = %v, want ErrUnhealthy", err)
	}
	if f.confirms.Load() != 0 {
		t.Error("confirmed")
	}
}

// A reply refused once, right after the server rotated its keys, does not fail the new build: the config
// fetch that follows takes the new keys and the next reply is accepted.
func TestNewVersionSurvivesOneRefusedReplyAfterAKeyRotation(t *testing.T) {
	t.Parallel()
	f := &fakeUpdater{enabled: true}
	r, a := updaterRig(t, f)
	expectCanceled(t, r.run(a, 2, nil))
	f.pending.Store(true)
	_, otherKey, _ := ed25519.GenerateKey(nil)
	reply := `{"commands":[],"config_etag":""}`
	r.override.Store(&reply)
	r.replyKey.Store(&otherKey)
	b := r.newAgent(func(o *Options) { o.Updater = f })
	expectCanceled(t, r.run(b, 30, func(n int) {
		if n == 1 { // the first heartbeat was refused; the rest are signed as usual
			r.override.Store(nil)
			r.replyKey.Store(nil)
		}
	}))
	if f.confirms.Load() != 1 {
		t.Fatalf("%d confirmations, want 1", f.confirms.Load())
	}
}

// A server that is unwell (5xx, 429) says nothing against the new build: it stays pending, and confirms once
// the server answers.
func TestNewVersionStaysPendingWhileTheServerIsUnwell(t *testing.T) {
	t.Parallel()
	for _, status := range []int32{500, 503, 429} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			t.Parallel()
			f := &fakeUpdater{enabled: true}
			r, a := updaterRig(t, f)
			expectCanceled(t, r.run(a, 2, nil))
			f.pending.Store(true)
			r.configStatus.Store(status)
			b := r.newAgent(func(o *Options) { o.Updater = f })
			expectCanceled(t, r.run(b, 400, func(n int) {
				if n == 399 {
					r.configStatus.Store(0)
				}
			}))
			if f.confirms.Load() != 1 {
				t.Errorf("%d confirmations, want 1", f.confirms.Load())
			}
		})
	}
}

func TestNetworkError(t *testing.T) {
	t.Parallel()
	refused := &url.Error{Op: "Get", URL: "https://x", Err: &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}}
	for err, want := range map[error]bool{
		refused:                                     true,
		context.DeadlineExceeded:                    true,
		fmt.Errorf("wrapped: %w", refused):          true,
		io.ErrUnexpectedEOF:                         true,
		&client.StatusError{Status: 500}:            true,
		&client.StatusError{Status: 429}:            true,
		&client.StatusError{Status: 403}:            false,
		&client.StatusError{Status: 404}:            false,
		errors.New("config refused: bad signature"): false,
		client.ErrBadReply:                          false,
	} {
		if got := networkError(err); got != want {
			t.Errorf("networkError(%v) = %v, want %v", err, got, want)
		}
	}
}

// elapsedHook calls f with the time since start on each round.
func elapsedHook(r *loopRig, start time.Time, f func(el time.Duration)) func(int) {
	return func(int) { f(r.clock.Now().Sub(start)) }
}

func TestSlowKioskStartWithinTheWindowIsFine(t *testing.T) {
	t.Parallel()
	f := &fakeUpdater{enabled: true}
	f.pending.Store(true)
	r, a := updaterRig(t, f)
	r.kiosk.dead = true
	start := r.clock.Now()
	err := r.run(a, 200, elapsedHook(r, start, func(el time.Duration) {
		if el >= 115*time.Second {
			r.kiosk.dead = false
		}
	}))
	expectCanceled(t, err)
	if f.confirms.Load() != 1 {
		t.Errorf("%d confirmations, want 1", f.confirms.Load())
	}
}

// The browser was up, then died, and the config only arrives after the window: the build is not failed for a
// death the watchdog deals with.
func TestKioskThatWasAliveAndLaterDiedIsNotAFailure(t *testing.T) {
	t.Parallel()
	f := &fakeUpdater{enabled: true}
	f.pending.Store(true)
	r, a := updaterRig(t, f)
	expectCanceled(t, r.run(a, 2, nil)) // an earlier run stored the config
	r.configStatus.Store(503)           // the server is unwell: no fetch works yet
	r.kiosk.dead = true
	b := r.newAgent(func(o *Options) { o.Updater = f })
	start := r.clock.Now()
	err := r.run(b, 200, elapsedHook(r, start, func(el time.Duration) {
		switch {
		case el >= 125*time.Second:
			r.configStatus.Store(0)
		case el >= 100*time.Second:
			r.kiosk.dead = true
		case el >= 30*time.Second:
			r.kiosk.dead = false
		}
	}))
	expectCanceled(t, err)
	if f.confirms.Load() != 1 {
		t.Errorf("%d confirmations, want 1", f.confirms.Load())
	}
}

func TestTLSTroubleIsNotTheBuildsFault(t *testing.T) {
	t.Parallel()
	notYet := x509.CertificateInvalidError{Reason: x509.Expired}
	for name, err := range map[string]error{
		"certificate not yet valid (no clock)": &url.Error{Op: "Get", URL: "https://x", Err: &tls.CertificateVerificationError{Err: notYet}},
		"bare invalid certificate":             notYet,
		"unknown authority":                    x509.UnknownAuthorityError{},
		"hostname":                             x509.HostnameError{Host: "x"},
		"not TLS at all":                       tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"},
		"alert":                                fmt.Errorf("get: %w", tls.AlertError(40)),
		"handshake text":                       errors.New("remote error: tls: handshake failure"),
	} {
		if !networkError(err) {
			t.Errorf("%s: counted against the build", name)
		}
	}
}
