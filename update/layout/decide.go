// SPDX-License-Identifier: Apache-2.0

package layout

// Facts is what the launcher knows when it starts.
type Facts struct {
	Rec     Record
	HaveRec bool
	// Current is the version the current link names; CurrentOK is false when the link is missing, broken or
	// names an incomplete version.
	Current   string
	CurrentOK bool
	// FromOK is whether Rec.From is installed. Best is the highest installed version, other than Rec.To while
	// the record is pending or rolled back; BestOK is false when there is none.
	FromOK bool
	Best   string
	BestOK bool
}

// Plan is what to do before starting an agent. Flip, if not empty, is made first; then Write, if not nil; then
// Run is started. Run is empty when no version can be started.
type Plan struct {
	Run   string
	Flip  string
	Write *Record
}

// Decide is the launcher's whole policy.
//
//   - No record, or one that cannot be read: start whatever current names.
//   - A pending update whose version is current: count the start; after MaxStarts starts that never confirmed,
//     go back to the version it came from (or the best other one) and record the rollback.
//   - A current link that names nothing usable: repair it with the best version on disk.
//
// A flip is always made before the record is written: a crash between them leaves the old version current
// with a stale pending record, which only costs a retry, whereas the other order could leave a bad version
// running with nothing counting its starts.
func Decide(f Facts) Plan {
	pending := f.HaveRec && f.Rec.State == StatePending
	if pending && f.CurrentOK && f.Current == f.Rec.To {
		if f.Rec.Attempts < MaxStarts {
			r := f.Rec
			r.Attempts++
			return Plan{Run: f.Current, Write: &r}
		}
		if target, ok := rollbackTarget(f); ok {
			r := f.Rec
			r.State = StateRolledBack
			return Plan{Run: target, Flip: target, Write: &r}
		}
		return Plan{Run: f.Current} // nothing to go back to: keep what is there
	}
	if f.CurrentOK {
		return Plan{Run: f.Current}
	}
	if !f.BestOK {
		return Plan{}
	}
	p := Plan{Run: f.Best, Flip: f.Best}
	if pending {
		r := f.Rec
		r.State = StateRolledBack
		p.Write = &r
	}
	return p
}

func rollbackTarget(f Facts) (string, bool) {
	if f.FromOK && f.Rec.From != f.Rec.To {
		return f.Rec.From, true
	}
	return f.Best, f.BestOK
}

// Gather reads the facts from disk.
func (l Layout) Gather() Facts {
	var f Facts
	f.Rec, f.HaveRec = l.Record()
	if v, ok := l.Current(); ok && l.Complete(v) {
		f.Current, f.CurrentOK = v, true
	}
	if f.HaveRec {
		f.FromOK = f.Rec.From != "" && l.Complete(f.Rec.From)
	}
	// The version of a pending or rolled-back update is not a place to land; once it is good it is.
	if f.HaveRec && (f.Rec.State == StatePending || f.Rec.State == StateRolledBack) {
		f.Best, f.BestOK = l.Best(f.Rec.To)
	} else {
		f.Best, f.BestOK = l.Best()
	}
	return f
}

// Prepare applies the plan Decide makes and returns the executable to start. A step that fails (a read-only
// disk, say) is reported in problems and does not stop the start: a screen should come up with what it has.
// path is empty only when no complete version is installed.
func (l Layout) Prepare() (path string, problems []error) {
	f := l.Gather()
	p := Decide(f)
	if p.Run == "" {
		return "", []error{errNoVersion}
	}
	if p.Flip != "" {
		if err := l.Flip(p.Flip); err != nil {
			// Without the flip a rollback record would leave the bad version current and uncounted: leave the
			// record as it is, and the next start tries again.
			return l.Binary(p.Run), append(problems, err)
		}
	}
	if p.Write != nil {
		if err := l.WriteRecord(*p.Write); err != nil {
			problems = append(problems, err)
		}
	}
	return l.Binary(p.Run), problems
}
