// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cache

import "golang.org/x/sys/unix"

// DefaultMax is half the space available to the agent on the file system holding dir.
func DefaultMax(dir string) (int64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(uint64(st.Bavail)*uint64(st.Bsize)) / 2, nil
}
