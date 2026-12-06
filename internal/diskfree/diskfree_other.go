// SPDX-License-Identifier: Apache-2.0

//go:build !unix && !windows

// Package diskfree reports the free space of a file system.
package diskfree

import "errors"

// Avail is not available on this system.
func Avail(dir string) (int64, error) {
	return 0, errors.New("free disk space is not available on this system")
}
