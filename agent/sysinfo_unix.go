// SPDX-License-Identifier: Apache-2.0

//go:build unix

package agent

import "golang.org/x/sys/unix"

// diskFreeMB is the space, in MiB, available to the agent on the file system holding path.
func diskFreeMB(path string) (int64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, err
	}
	return int64(uint64(st.Bavail) * uint64(st.Bsize) >> 20), nil
}
