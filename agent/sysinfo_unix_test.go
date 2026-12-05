// SPDX-License-Identifier: Apache-2.0

//go:build unix

package agent

import "testing"

func TestDiskFreeMB(t *testing.T) {
	t.Parallel()
	mb, err := diskFreeMB(t.TempDir())
	if err != nil || mb <= 0 {
		t.Fatalf("diskFreeMB = %d, %v", mb, err)
	}
	if _, err := diskFreeMB("/definitely/not/here"); err == nil {
		t.Fatal("no error for a missing path")
	}
}
