// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package agent

import "errors"

// diskFreeMB is not available on this platform; the status reports 0.
func diskFreeMB(string) (int64, error) {
	return 0, errors.New("agent: free disk space is not available here")
}
