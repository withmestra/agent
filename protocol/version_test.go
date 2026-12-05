// SPDX-License-Identifier: Apache-2.0

package protocol

import "testing"

func TestCompareVersions(t *testing.T) {
	t.Parallel()
	// The ordering from the Semantic Versioning 2.0.0 specification, item 11, then equal and build cases.
	ordered := []string{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.1.0", "2.0.0", "10.0.0"}
	for i, a := range ordered {
		for j, b := range ordered {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got, err := CompareVersions(a, b); err != nil || got != want {
				t.Errorf("CompareVersions(%q, %q) = %d, %v; want %d", a, b, got, err, want)
			}
		}
	}
	if got, err := CompareVersions("1.0.0+a", "1.0.0+b"); err != nil || got != 0 {
		t.Errorf("build metadata not ignored: %d %v", got, err)
	}
	if got, _ := CompareVersions("0.1.9", "0.1.10"); got != -1 {
		t.Errorf("0.1.9 vs 0.1.10 = %d", got)
	}
	for _, bad := range []string{"", "v1.0.0", "1.0", "1.0.0.0", "01.0.0", "1.0.0-", "1.0.0-01", "dev", "1.0.0+", "99999999999999999999.0.0", " 1.0.0"} {
		if _, err := CompareVersions(bad, "1.0.0"); err == nil {
			t.Errorf("%q accepted as a", bad)
		}
		if _, err := CompareVersions("1.0.0", bad); err == nil {
			t.Errorf("%q accepted as b", bad)
		}
	}
}
