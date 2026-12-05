// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"fmt"
	"strings"
	"time"
	_ "time/tzdata" // zone names must resolve on minimal images that carry no zoneinfo

	"withmestra.com/agent/protocol"
)

// window is one on/off entry of the settings: the display is on from on to off on each listed weekday. An off
// earlier than on ends the next day; the weekday names the day the window starts.
type window struct {
	days     [7]bool // indexed by time.Weekday
	onH, onM int
	offH     int
	offM     int
}

// Schedule is the display's on/off timetable in one time zone. All times are local wall-clock times of that
// zone, so a window keeps its clock times through a change to or from daylight saving time, even though the
// day is 23 or 25 hours long. A wall-clock time that does not exist on a changeover day (the hour that is
// skipped) or exists twice is placed as Go's time.Date places it.
type Schedule struct {
	loc     *time.Location
	windows []window
}

var weekdayIndex = map[string]time.Weekday{
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
}

func parseHM(s string) (h, m int) {
	fmt.Sscanf(s, "%d:%d", &h, &m)
	return
}

// NewSchedule builds the schedule for the windows in zone. An empty zone uses fallback (the system's zone). The
// windows must already pass protocol.OnOff.Validate. With no windows the schedule is empty: Active is false and
// the display is left alone.
func NewSchedule(zone string, windows []protocol.OnOff, fallback *time.Location) (*Schedule, error) {
	loc := fallback
	if loc == nil {
		loc = time.Local
	}
	var zerr error
	if zone == "Local" {
		zerr = fmt.Errorf("timezone %q is not an IANA zone name; using the system's", zone)
	} else if zone != "" {
		l, err := time.LoadLocation(zone)
		if err != nil {
			zerr = fmt.Errorf("timezone %q: %w; using the system's", zone, err)
		} else {
			loc = l
		}
	}
	s := &Schedule{loc: loc}
	for _, o := range windows {
		if err := o.Validate(); err != nil {
			return nil, err
		}
		var w window
		w.onH, w.onM = parseHM(o.On)
		w.offH, w.offM = parseHM(o.Off)
		if o.Days == "" {
			for i := range w.days {
				w.days[i] = true
			}
		} else {
			for _, d := range strings.Split(o.Days, ",") {
				w.days[weekdayIndex[d]] = true
			}
		}
		s.windows = append(s.windows, w)
	}
	return s, zerr
}

// Active reports whether the schedule has any window. An inactive schedule never switches the display.
func (s *Schedule) Active() bool { return s != nil && len(s.windows) > 0 }

// span is one occurrence of a window.
type span struct{ start, end time.Time }

// spans lists the occurrences of every window that start on a local day from day-1 to day+days, in no order.
func (s *Schedule) spans(t time.Time, days int) []span {
	local := t.In(s.loc)
	y, m, d := local.Date()
	var out []span
	for i := -1; i <= days; i++ {
		day := time.Date(y, m, d+i, 12, 0, 0, 0, s.loc) // noon: a safe anchor for the weekday and date
		for _, w := range s.windows {
			if !w.days[day.Weekday()] {
				continue
			}
			dy, dm, dd := day.Date()
			start := time.Date(dy, dm, dd, w.onH, w.onM, 0, 0, s.loc)
			endDay := dd
			if w.offH*60+w.offM < w.onH*60+w.onM {
				endDay++
			}
			end := time.Date(dy, dm, endDay, w.offH, w.offM, 0, 0, s.loc)
			if !end.After(start) {
				// Only possible when a changeover moves a wall-clock time across the other; skip the oddity.
				continue
			}
			out = append(out, span{start, end})
		}
	}
	return out
}

// On reports whether the display should be on at t. It is meaningful only when Active.
func (s *Schedule) On(t time.Time) bool {
	for _, sp := range s.spans(t, 0) {
		if !t.Before(sp.start) && t.Before(sp.end) {
			return true
		}
	}
	return false
}

// Next returns the first moment after t at which a window starts or ends, which is the earliest time the
// answer of On can change. It is the zero time when the schedule is inactive.
func (s *Schedule) Next(t time.Time) time.Time {
	if !s.Active() {
		return time.Time{}
	}
	var best time.Time
	for _, sp := range s.spans(t, 8) {
		for _, edge := range []time.Time{sp.start, sp.end} {
			if edge.After(t) && (best.IsZero() || edge.Before(best)) {
				best = edge
			}
		}
	}
	return best
}
