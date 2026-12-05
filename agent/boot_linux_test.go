// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"testing"
	"time"
)

func TestBootTimeIsBeforeNow(t *testing.T) {
	t.Parallel()
	now := time.Now()
	bt, err := bootTime(now)
	if err != nil {
		t.Skipf("no /proc/uptime here: %v", err)
	}
	if bt <= 0 || bt > now.Unix() {
		t.Fatalf("boot time %d, now %d", bt, now.Unix())
	}
}
