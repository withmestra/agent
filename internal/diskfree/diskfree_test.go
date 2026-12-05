// SPDX-License-Identifier: Apache-2.0

//go:build unix

package diskfree

import "testing"

func TestAvailPositive(t *testing.T) {
	t.Parallel()
	n, err := Avail(t.TempDir())
	if err != nil || n <= 0 {
		t.Fatalf("Avail = %d, %v", n, err)
	}
}
