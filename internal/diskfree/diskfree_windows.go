// SPDX-License-Identifier: Apache-2.0

// Package diskfree reports the free space of a file system.
package diskfree

import "golang.org/x/sys/windows"

// Avail returns the bytes available to the agent on the volume holding dir.
func Avail(dir string) (int64, error) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	var avail, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(p, &avail, &total, &free); err != nil {
		return 0, err
	}
	return int64(avail), nil
}
