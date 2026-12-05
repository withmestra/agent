// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// bootTime returns when the machine booted, as unix seconds, from the uptime the kernel reports.
func bootTime(now time.Time) (int64, error) {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, err
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0, fmt.Errorf("agent: /proc/uptime is empty")
	}
	up, err := strconv.ParseFloat(f[0], 64)
	if err != nil || up < 0 {
		return 0, fmt.Errorf("agent: /proc/uptime: %q", f[0])
	}
	return now.Add(-time.Duration(up * float64(time.Second))).Unix(), nil
}
