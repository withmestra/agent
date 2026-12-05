// SPDX-License-Identifier: Apache-2.0

// Package agent holds the device agent's behaviour: pairing, and what later builds on it.
package agent

import (
	"context"
	"time"
)

// Sleeper waits for d or until ctx ends, returning ctx's error in that case. Code that waits takes one so that
// tests control time.
type Sleeper func(ctx context.Context, d time.Duration) error

// RealSleep is the Sleeper that really waits.
func RealSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
