// SPDX-License-Identifier: Apache-2.0

package layout

import (
	"fmt"

	"withmestra.com/agent/protocol"
)

func errNotInstalled(v string) error { return fmt.Errorf("layout: version %q is not installed", v) }

// AdoptPackaged makes version v, which a package has just installed, the one to run, unless the machine is
// already running something better. The current link is moved when there is none, when it does not name a
// complete version, or when v is newer (by semver) than the version it names. A machine that updated itself
// past the package keeps running the newer build. It reports whether the link moved. When it does, the update
// record is reset: the old record described a different change.
func (l Layout) AdoptPackaged(v string) (moved bool, err error) {
	if !l.Complete(v) {
		return false, errNotInstalled(v)
	}
	if cur, ok := l.Current(); ok && l.Complete(cur) {
		if cmp, err := protocol.CompareVersions(v, cur); err == nil && cmp <= 0 {
			return false, nil
		}
	}
	if err := l.Flip(v); err != nil {
		return false, err
	}
	if err := l.WriteRecord(Record{State: StateIdle}); err != nil {
		return true, err
	}
	return true, nil
}
