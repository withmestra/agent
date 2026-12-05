// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"testing"
	"time"
	"withmestra.com/agent/device"

	"withmestra.com/agent/protocol"
)

func zone(t *testing.T, name string) *time.Location {
	t.Helper()
	l, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func sched(t *testing.T, tz string, w ...protocol.OnOff) *Schedule {
	t.Helper()
	s, err := NewSchedule(tz, w, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestScheduleSingleDay(t *testing.T) {
	t.Parallel()
	syd := zone(t, "Australia/Sydney")
	s := sched(t, "Australia/Sydney", protocol.OnOff{On: "07:00", Off: "22:00"})
	at := func(d, h, m, sec int) time.Time { return time.Date(2030, 3, d, h, m, sec, 0, syd) }
	for _, tc := range []struct {
		t  time.Time
		on bool
	}{
		{at(5, 6, 59, 59), false}, {at(5, 7, 0, 0), true}, {at(5, 21, 59, 59), true}, {at(5, 22, 0, 0), false}, {at(5, 3, 0, 0), false},
	} {
		if got := s.On(tc.t); got != tc.on {
			t.Errorf("On(%v) = %v", tc.t, got)
		}
	}
	if got, want := s.Next(at(5, 12, 0, 0)), at(5, 22, 0, 0); !got.Equal(want) {
		t.Errorf("Next at noon = %v, want %v", got, want)
	}
	if got, want := s.Next(at(5, 22, 0, 0)), at(6, 7, 0, 0); !got.Equal(want) {
		t.Errorf("Next at the off time = %v, want %v", got, want)
	}
}

func TestScheduleDaysAndOvernight(t *testing.T) {
	t.Parallel()
	loc := zone(t, "Europe/Berlin")
	// 2030-03-01 is a Friday.
	s := sched(t, "Europe/Berlin", protocol.OnOff{Days: "fri", On: "22:00", Off: "02:00"})
	at := func(d, h, m int) time.Time { return time.Date(2030, 3, d, h, m, 0, 0, loc) }
	for _, tc := range []struct {
		t    time.Time
		on   bool
		name string
	}{
		{at(1, 21, 0), false, "Friday before"},
		{at(1, 22, 30), true, "Friday night"},
		{at(2, 1, 0), true, "Saturday small hours, from Friday's window"},
		{at(2, 2, 0), false, "Saturday after"},
		{at(2, 23, 0), false, "Saturday night is not listed"},
		{at(3, 1, 0), false, "Sunday small hours"},
	} {
		if got := s.On(tc.t); got != tc.on {
			t.Errorf("%s: On(%v) = %v", tc.name, tc.t, got)
		}
	}
	// With no windows listed for the next days the next change is a week away.
	if got, want := s.Next(at(2, 2, 0)), at(8, 22, 0); !got.Equal(want) {
		t.Errorf("Next = %v, want %v", got, want)
	}
}

func TestScheduleWindowsOverlap(t *testing.T) {
	t.Parallel()
	s := sched(t, "UTC", protocol.OnOff{On: "08:00", Off: "12:00"}, protocol.OnOff{On: "11:00", Off: "15:00"})
	at := func(h int) time.Time { return time.Date(2030, 3, 5, h, 30, 0, 0, time.UTC) }
	for h, want := range map[int]bool{7: false, 8: true, 11: true, 12: true, 14: true, 15: false} {
		if got := s.On(at(h)); got != want {
			t.Errorf("On(%d:30) = %v, want %v", h, got, want)
		}
	}
}

func TestScheduleEmptyAndBad(t *testing.T) {
	t.Parallel()
	s := sched(t, "")
	if s.Active() || !s.Next(time.Now()).IsZero() {
		t.Fatal("an empty schedule is active")
	}
	var nilSched *Schedule
	if nilSched.Active() || !nilSched.Next(time.Now()).IsZero() {
		t.Fatal("a nil schedule is active")
	}
	// An unknown zone falls back to the system's and says so.
	fb := zone(t, "Asia/Tokyo")
	s, err := NewSchedule("Mars/Olympus", []protocol.OnOff{{On: "07:00", Off: "08:00"}}, fb)
	if err == nil || s == nil || s.loc != fb {
		t.Fatalf("unknown zone: %v, %v", s, err)
	}
	if s, err := NewSchedule("", []protocol.OnOff{{On: "07:00", Off: "07:00"}}, nil); err == nil || s != nil {
		t.Fatalf("a window that starts and ends together was accepted: %v, %v", s, err)
	}
}

// A changeover moves the clock by an hour, but windows stay on their clock times.
func TestScheduleAcrossSpringForward(t *testing.T) {
	t.Parallel()
	syd := zone(t, "Australia/Sydney")
	s := sched(t, "Australia/Sydney", protocol.OnOff{On: "07:00", Off: "22:00"})
	// Sydney moves to daylight time at 02:00 on 2030-10-06, so that day has 23 hours.
	off := time.Date(2030, 10, 5, 22, 0, 0, 0, syd)
	on := s.Next(off)
	if want := time.Date(2030, 10, 6, 7, 0, 0, 0, syd); !on.Equal(want) {
		t.Fatalf("Next = %v, want %v", on, want)
	}
	if on.Sub(off) != 8*time.Hour {
		t.Fatalf("the night lasted %v, want 8h of real time", on.Sub(off))
	}
	if s.On(on.Add(-time.Second)) || !s.On(on) {
		t.Fatal("not on at 07:00 on the changeover day")
	}
	if got, want := s.Next(on), time.Date(2030, 10, 6, 22, 0, 0, 0, syd); !got.Equal(want) {
		t.Fatalf("Next after on = %v, want %v", got, want)
	}
}

func TestScheduleAcrossFallBack(t *testing.T) {
	t.Parallel()
	ber := zone(t, "Europe/Berlin")
	s := sched(t, "Europe/Berlin", protocol.OnOff{Days: "sat", On: "22:00", Off: "06:00"})
	// Berlin leaves daylight time at 03:00 on 2030-10-27, so the night from Saturday to Sunday has 9 hours.
	on := time.Date(2030, 10, 26, 22, 0, 0, 0, ber)
	if !s.On(on) {
		t.Fatal("not on at 22:00 on Saturday")
	}
	off := s.Next(on)
	if want := time.Date(2030, 10, 27, 6, 0, 0, 0, ber); !off.Equal(want) {
		t.Fatalf("Next = %v, want %v", off, want)
	}
	if off.Sub(on) != 9*time.Hour {
		t.Fatalf("the window lasted %v, want 9h of real time", off.Sub(on))
	}
	if !s.On(off.Add(-time.Second)) || s.On(off) {
		t.Fatal("wrong state around 06:00 on the changeover day")
	}
	// The repeated hour (02:00 to 03:00 happens twice) does not end the window early.
	for _, h := range []time.Duration{3 * time.Hour, 4 * time.Hour, 5 * time.Hour} {
		if !s.On(on.Add(h)) {
			t.Errorf("off %v into the window", h)
		}
	}
}

// A window that starts in the hour a spring-forward skips still starts, once.
func TestScheduleStartInTheSkippedHour(t *testing.T) {
	t.Parallel()
	syd := zone(t, "Australia/Sydney")
	s := sched(t, "Australia/Sydney", protocol.OnOff{On: "02:30", Off: "05:00"})
	before := time.Date(2030, 10, 6, 1, 0, 0, 0, syd)
	next := s.Next(before)
	if !next.After(before) || next.After(time.Date(2030, 10, 6, 4, 0, 0, 0, syd)) {
		t.Fatalf("Next = %v", next)
	}
	if !s.On(next) {
		t.Fatalf("not on at the start the schedule named: %v", next)
	}
	if s.On(time.Date(2030, 10, 6, 5, 0, 0, 0, syd)) {
		t.Fatal("still on at 05:00")
	}
}

func drive(t *testing.T, tz string, start time.Time, w protocol.OnOff, sleeps int) []powerCall {
	t.Helper()
	r := newLoopRig(t)
	r.clock.t = start
	r.set(protocol.App{Kind: protocol.AppNone}, protocol.Settings{HeartbeatS: 600, Timezone: tz, OnOff: []protocol.OnOff{w}})
	expectCanceled(t, r.run(r.newAgent(), sleeps, nil))
	return r.dev.powers
}

func TestAgentSwitchesTheDisplayThroughSpringForward(t *testing.T) {
	t.Parallel()
	syd := zone(t, "Australia/Sydney")
	start := time.Date(2030, 10, 5, 21, 0, 0, 0, syd)
	got := drive(t, "Australia/Sydney", start, protocol.OnOff{On: "07:00", Off: "22:00"}, 70)
	want := []powerCall{
		{true, time.Date(2030, 10, 5, 21, 0, 0, 0, syd)},
		{false, time.Date(2030, 10, 5, 22, 0, 0, 0, syd)},
		{true, time.Date(2030, 10, 6, 7, 0, 0, 0, syd)},
	}
	checkCalls(t, got, want)
}

func TestAgentSwitchesTheDisplayThroughFallBack(t *testing.T) {
	t.Parallel()
	ber := zone(t, "Europe/Berlin")
	start := time.Date(2030, 10, 26, 21, 0, 0, 0, ber)
	got := drive(t, "Europe/Berlin", start, protocol.OnOff{Days: "sat", On: "22:00", Off: "06:00"}, 70)
	want := []powerCall{
		{false, time.Date(2030, 10, 26, 21, 0, 0, 0, ber)}, // outside the window at start
		{true, time.Date(2030, 10, 26, 22, 0, 0, 0, ber)},
		{false, time.Date(2030, 10, 27, 6, 0, 0, 0, ber)},
	}
	checkCalls(t, got, want)
}

func checkCalls(t *testing.T, got, want []powerCall) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("display switched %d times, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i].on != want[i].on || !got[i].at.Equal(want[i].at) {
			t.Errorf("switch %d = %v at %v, want %v at %v", i, got[i].on, got[i].at, want[i].on, want[i].at)
		}
	}
}

func TestUnsupportedDisplaySwitchIsNotRetriedForever(t *testing.T) {
	t.Parallel()
	r := newLoopRig(t)
	r.set(protocol.App{Kind: protocol.AppNone}, protocol.Settings{OnOff: []protocol.OnOff{{On: "00:00", Off: "23:59"}}})
	r.dev.Err = device.ErrUnsupported
	expectCanceled(t, r.run(r.newAgent(), 6, nil))
	if len(r.dev.powers) != 1 {
		t.Fatalf("display switch tried %d times", len(r.dev.powers))
	}
}
