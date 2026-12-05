// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"testing"
	"time"

	"withmestra.com/agent/device"
	"withmestra.com/agent/protocol"
	"withmestra.com/agent/state"
)

// fakeBundles stands in for the agent: the app on screen, and what the watchdog did to it.
type fakeBundles struct {
	app         protocol.App
	good        []string
	rollbackTo  *protocol.App // what Rollback shows; nil means there is no good bundle
	rollbacks   int
	rollbackErr error
}

func (b *fakeBundles) CurrentApp() protocol.App { return b.app }
func (b *fakeBundles) MarkGood(sha string) error {
	b.good = append(b.good, sha)
	return nil
}
func (b *fakeBundles) Rollback(context.Context) (bool, error) {
	b.rollbacks++
	if b.rollbackErr != nil {
		return false, b.rollbackErr
	}
	if b.rollbackTo == nil {
		return false, nil
	}
	b.app, b.rollbackTo = *b.rollbackTo, nil
	return true, nil
}

type dogRig struct {
	t       *testing.T
	clock   *fakeClock
	kiosk   *fakeKiosk
	bundles *fakeBundles
	ops     *device.Fake
	dir     *state.Dir
	dog     *Watchdog
	noted   int
}

var (
	dogV2     = protocol.App{Kind: protocol.AppBundle, SHA256: "bbbb", Version: "v2"}
	dogV1     = protocol.App{Kind: protocol.AppBundle, SHA256: "aaaa", Version: "v1"}
	dogURLApp = protocol.App{Kind: protocol.AppURL, URL: "https://example.com/screen"}
)

func newDogRig(t *testing.T, app protocol.App) *dogRig {
	t.Helper()
	dir, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := &dogRig{t: t, clock: &fakeClock{t: epoch}, kiosk: &fakeKiosk{}, bundles: &fakeBundles{app: app}, ops: device.NewFake(), dir: dir}
	r.restart()
	return r
}

// restart makes a new Watchdog over the same state directory, as an agent restart does.
func (r *dogRig) restart() {
	r.t.Helper()
	dog, err := NewWatchdog(WatchdogOptions{Kiosk: r.kiosk, Bundles: r.bundles, Ops: r.ops, State: r.dir,
		Now: r.clock.Now, OnRestart: func() { r.noted++ }})
	if err != nil {
		r.t.Fatal(err)
	}
	r.dog = dog
}

// tick makes n checks, one every 30 seconds, the first at the current time.
func (r *dogRig) tick(n int) {
	r.t.Helper()
	for range n {
		if err := r.dog.Tick(context.Background()); err != nil {
			r.t.Fatal(err)
		}
		r.clock.Add(DefaultWatchEvery)
	}
}

func TestWatchdogDefaults(t *testing.T) {
	t.Parallel()
	if r := newDogRig(t, dogURLApp); r.dog.Every() != 30*time.Second {
		t.Fatalf("Every = %v", r.dog.Every())
	}
}

func TestRestartsAfterTwoChecksInARow(t *testing.T) {
	t.Parallel()
	r := newDogRig(t, dogURLApp)
	r.kiosk.dead = true
	r.tick(1)
	if r.kiosk.restarts != 0 {
		t.Fatal("restarted after one check")
	}
	r.tick(1)
	if r.kiosk.restarts != 1 || r.noted != 1 {
		t.Fatalf("restarts = %d, noted %d after two checks", r.kiosk.restarts, r.noted)
	}
	// The count starts again after a restart: two more checks for the next one.
	r.tick(1)
	if r.kiosk.restarts != 1 {
		t.Fatal("restarted again after one check")
	}
	r.tick(1)
	if r.kiosk.restarts != 2 {
		t.Fatalf("restarts = %d", r.kiosk.restarts)
	}
}

func TestOneMissedCheckIsNotACrash(t *testing.T) {
	t.Parallel()
	r := newDogRig(t, dogURLApp)
	for range 10 {
		r.kiosk.dead = true
		r.tick(1)
		r.kiosk.dead = false
		r.tick(1)
	}
	if r.kiosk.restarts != 0 {
		t.Fatalf("restarts = %d", r.kiosk.restarts)
	}
}

func TestShowingAnotherAppIsNotACrash(t *testing.T) {
	t.Parallel()
	r := newDogRig(t, dogV1)
	r.kiosk.dead = true
	r.tick(1) // one check short of a restart
	r.bundles.app = dogV2
	r.tick(1) // the new app is on screen: the count starts again
	if r.kiosk.restarts != 0 {
		t.Fatal("restarted across a switch")
	}
	r.tick(1)
	if r.kiosk.restarts != 1 {
		t.Fatalf("restarts = %d", r.kiosk.restarts)
	}
}

func TestNothingOnScreenIsLeftAlone(t *testing.T) {
	t.Parallel()
	r := newDogRig(t, protocol.App{})
	r.kiosk.dead = true
	r.tick(6)
	if r.kiosk.restarts != 0 {
		t.Fatal("restarted with nothing shown")
	}
}

func TestBundleIsMarkedGoodAfterTenMinutesAlive(t *testing.T) {
	t.Parallel()
	r := newDogRig(t, dogV2)
	// The first check at t=0 finds it running; the 20th, at t=9m30s, is not yet ten minutes.
	r.tick(20)
	if len(r.bundles.good) != 0 {
		t.Fatalf("marked good early: %v", r.bundles.good)
	}
	r.tick(1) // t=10m
	if len(r.bundles.good) != 1 || r.bundles.good[0] != "bbbb" {
		t.Fatalf("good = %v", r.bundles.good)
	}
	r.tick(40)
	if len(r.bundles.good) != 1 {
		t.Fatalf("marked more than once: %v", r.bundles.good)
	}
}

func TestAGapRestartsTheTenMinutes(t *testing.T) {
	t.Parallel()
	r := newDogRig(t, dogV2)
	r.tick(15)
	r.kiosk.dead = true
	r.tick(1)
	r.kiosk.dead = false
	r.tick(20) // 20 checks after the gap start: 9m30s of running
	if len(r.bundles.good) != 0 {
		t.Fatalf("a gap did not start the time again: %v", r.bundles.good)
	}
	r.tick(1)
	if len(r.bundles.good) != 1 {
		t.Fatal("not marked good ten minutes after the gap")
	}
}

func TestAURLAppIsNeverMarkedGood(t *testing.T) {
	t.Parallel()
	r := newDogRig(t, dogURLApp)
	r.tick(40)
	if len(r.bundles.good) != 0 {
		t.Fatalf("good = %v", r.bundles.good)
	}
}

func TestRollsBackAfterThreeRestartsOfANewBundle(t *testing.T) {
	t.Parallel()
	r := newDogRig(t, dogV2)
	r.bundles.rollbackTo = &dogV1
	r.kiosk.dead = true
	r.tick(5) // 4 checks make 2 restarts; the 5th is half way to a third
	if r.kiosk.restarts != 2 || r.bundles.rollbacks != 0 {
		t.Fatalf("restarts = %d, rollbacks = %d", r.kiosk.restarts, r.bundles.rollbacks)
	}
	r.tick(1)
	if r.kiosk.restarts != 3 || r.bundles.rollbacks != 1 || r.bundles.app != dogV1 {
		t.Fatalf("restarts = %d, rollbacks = %d, app %+v", r.kiosk.restarts, r.bundles.rollbacks, r.bundles.app)
	}
	if r.ops.Rebooted != 0 {
		t.Fatal("rebooted")
	}
	// The bundle that came back is a different app: it has its own count, and is restarted like any other.
	r.tick(2)
	if r.kiosk.restarts != 4 {
		t.Fatalf("restarts = %d", r.kiosk.restarts)
	}
	if r.bundles.rollbacks != 1 {
		t.Fatalf("rolled back again: %d", r.bundles.rollbacks)
	}
}

func TestAGoodBundleIsNotRolledBack(t *testing.T) {
	t.Parallel()
	r := newDogRig(t, dogV2)
	r.bundles.rollbackTo = &dogV1
	r.tick(21) // ten minutes running: marked good
	r.kiosk.dead = true
	r.tick(10)
	if r.kiosk.restarts != 5 || r.bundles.rollbacks != 0 {
		t.Fatalf("restarts = %d, rollbacks = %d", r.kiosk.restarts, r.bundles.rollbacks)
	}
}

func TestRestartsOutsideTheWindowDoNotCount(t *testing.T) {
	t.Parallel()
	r := newDogRig(t, dogV2)
	r.bundles.rollbackTo = &dogV1
	r.kiosk.dead = true
	r.tick(4) // two restarts, at 30 s and 90 s
	r.kiosk.dead = false
	r.clock.Add(10 * time.Minute) // both are older than ten minutes
	r.kiosk.dead = true
	r.tick(2) // a third restart, but only one within the window
	if r.kiosk.restarts != 3 || r.bundles.rollbacks != 0 {
		t.Fatalf("restarts = %d, rollbacks = %d", r.kiosk.restarts, r.bundles.rollbacks)
	}
}

func TestRollbackThatFindsNothingFallsToTheRebootRule(t *testing.T) {
	t.Parallel()
	r := newDogRig(t, dogV2) // no good bundle to go back to
	r.kiosk.dead = true
	r.tick(10) // five restarts
	if r.kiosk.restarts != 5 || r.ops.Rebooted != 0 {
		t.Fatalf("restarts = %d, reboots = %d", r.kiosk.restarts, r.ops.Rebooted)
	}
	r.tick(2) // the sixth
	if r.kiosk.restarts != 6 || r.ops.Rebooted != 1 {
		t.Fatalf("restarts = %d, reboots = %d", r.kiosk.restarts, r.ops.Rebooted)
	}
	if r.bundles.rollbacks == 0 {
		t.Fatal("never tried to roll back")
	}
}

func TestAURLAppNeverRollsBackButCanReboot(t *testing.T) {
	t.Parallel()
	r := newDogRig(t, dogURLApp)
	r.bundles.rollbackTo = &dogV1
	r.kiosk.dead = true
	r.tick(10)
	if r.ops.Rebooted != 0 {
		t.Fatal("rebooted early")
	}
	r.tick(2)
	if r.ops.Rebooted != 1 || r.bundles.rollbacks != 0 {
		t.Fatalf("reboots = %d, rollbacks = %d", r.ops.Rebooted, r.bundles.rollbacks)
	}
}

func TestRestartsSpreadOverMoreThanThirtyMinutesDoNotReboot(t *testing.T) {
	t.Parallel()
	r := newDogRig(t, dogURLApp)
	for range 8 { // a restart every 6 minutes
		r.kiosk.dead = true
		r.tick(2)
		r.kiosk.dead = false
		r.clock.Add(5 * time.Minute)
	}
	if r.kiosk.restarts != 8 || r.ops.Rebooted != 0 {
		t.Fatalf("restarts = %d, reboots = %d", r.kiosk.restarts, r.ops.Rebooted)
	}
}

func TestRebootLimitHoldsAfterTheAgentRestarts(t *testing.T) {
	t.Parallel()
	r := newDogRig(t, dogURLApp)
	r.kiosk.dead = true
	r.tick(12)
	if r.ops.Rebooted != 1 {
		t.Fatalf("reboots = %d", r.ops.Rebooted)
	}
	r.restart()
	// 58 more minutes of a dead app: 116 checks, many restarts, no second reboot.
	r.tick(116)
	if r.ops.Rebooted != 1 {
		t.Fatalf("reboots = %d within the hour", r.ops.Rebooted)
	}
	r.tick(10)
	if r.ops.Rebooted != 2 {
		t.Fatalf("reboots = %d after the hour", r.ops.Rebooted)
	}
}

func TestWatchdogFailedRebootMayBeTriedAgain(t *testing.T) {
	t.Parallel()
	r := newDogRig(t, dogURLApp)
	r.ops.Err = errors.New("no way")
	r.kiosk.dead = true
	r.tick(11)
	if err := r.dog.Tick(context.Background()); err == nil {
		t.Fatal("a failed reboot was not reported")
	}
	r.ops.Err = nil
	r.tick(2)
	if r.ops.Rebooted != 1 {
		t.Fatalf("reboots = %d", r.ops.Rebooted)
	}
}

func TestRestartCountsBelongToTheBundleVersion(t *testing.T) {
	t.Parallel()
	r := newDogRig(t, dogV2)
	r.bundles.rollbackTo = &dogV1
	r.kiosk.dead = true
	r.tick(4) // two restarts of v2
	r.bundles.app = dogV1
	r.tick(4) // two of v1: four altogether, but never three of one
	if r.bundles.rollbacks != 0 {
		t.Fatalf("rollbacks = %d", r.bundles.rollbacks)
	}
}

func TestCountsSurviveARestartOfTheAgent(t *testing.T) {
	t.Parallel()
	r := newDogRig(t, dogV2)
	r.bundles.rollbackTo = &dogV1
	r.kiosk.dead = true
	r.tick(4) // two restarts
	r.restart()
	r.tick(2)
	if r.bundles.rollbacks != 1 {
		t.Fatalf("rollbacks = %d: the count was lost", r.bundles.rollbacks)
	}
}

func TestACorruptFileStartsTheCountsAgain(t *testing.T) {
	t.Parallel()
	r := newDogRig(t, dogURLApp)
	if err := r.dir.WriteFile(WatchdogFile, []byte("{not json")); err != nil {
		t.Fatal(err)
	}
	r.restart()
	r.kiosk.dead = true
	r.tick(2)
	if r.kiosk.restarts != 1 {
		t.Fatalf("restarts = %d", r.kiosk.restarts)
	}
}

func TestWatchdogNeedsItsParts(t *testing.T) {
	t.Parallel()
	if _, err := NewWatchdog(WatchdogOptions{}); err == nil {
		t.Fatal("no error without parts")
	}
}

// Restarts recorded with a clock that was ahead (a machine with no battery clock that later synchronised) do not
// count, and are dropped when the list is next written.
func TestRestartsFromTheFutureDoNotCount(t *testing.T) {
	t.Parallel()
	r := newDogRig(t, dogV2)
	r.bundles.rollbackTo = &dogV1
	future := epoch.Add(24 * time.Hour)
	var recs []restartRecord
	for i := range 5 {
		recs = append(recs, restartRecord{App: appKey(dogV2), At: future.Add(time.Duration(i) * time.Minute)})
	}
	if err := r.dir.WriteJSON(WatchdogFile, watchdogState{Restarts: recs}); err != nil {
		t.Fatal(err)
	}
	r.restart()
	r.kiosk.dead = true
	r.tick(2) // one real restart
	if r.kiosk.restarts != 1 || r.bundles.rollbacks != 0 || r.ops.Rebooted != 0 {
		t.Fatalf("restarts %d, rollbacks %d, reboots %d: future records counted", r.kiosk.restarts, r.bundles.rollbacks, r.ops.Rebooted)
	}
	var saved watchdogState
	if _, err := r.dir.ReadJSON(WatchdogFile, &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved.Restarts) != 1 || saved.Restarts[0].At.After(r.clock.Now()) {
		t.Fatalf("saved restarts %+v, want only the real one", saved.Restarts)
	}
}
