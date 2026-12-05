// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package agent

import (
	"errors"
	"time"
)

// bootTime is not available here; the agent then reports the time it started.
func bootTime(time.Time) (int64, error) {
	return 0, errors.New("agent: boot time is not available here")
}
