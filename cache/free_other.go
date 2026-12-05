// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package cache

import "errors"

// DefaultMax is not available here; the caller must give an explicit size.
func DefaultMax(dir string) (int64, error) {
	return 0, errors.New("free disk space is not available on this system; set the cache size")
}
