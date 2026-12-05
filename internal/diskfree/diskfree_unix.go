// SPDX-License-Identifier: Apache-2.0

//go:build unix

// Package diskfree reports the free space of a file system.
package diskfree

import "golang.org/x/sys/unix"

// Avail returns the bytes available to the agent on the file system holding dir.
func Avail(dir string) (int64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(uint64(st.Bavail) * uint64(st.Bsize)), nil
}
