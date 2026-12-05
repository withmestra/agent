// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Versions are Semantic Versioning 2.0.0 strings without a "v" prefix: "0.1.1", "1.2.3-rc.1", "1.0.0+build5".
var semverPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)

// CompareVersions compares two versions by Semantic Versioning 2.0.0 precedence and returns -1, 0 or 1 for
// a < b, a == b, a > b. Build metadata (after "+") is ignored. A string that is not a version, including one
// with a "v" prefix, is an error.
func CompareVersions(a, b string) (int, error) {
	ma, mb := semverPattern.FindStringSubmatch(a), semverPattern.FindStringSubmatch(b)
	if ma == nil {
		return 0, fmt.Errorf("protocol: %q is not a version (want X.Y.Z, semver 2.0 without a v prefix)", a)
	}
	if mb == nil {
		return 0, fmt.Errorf("protocol: %q is not a version (want X.Y.Z, semver 2.0 without a v prefix)", b)
	}
	for i := 1; i <= 3; i++ {
		x, errx := strconv.ParseUint(ma[i], 10, 64)
		y, erry := strconv.ParseUint(mb[i], 10, 64)
		if errx != nil || erry != nil {
			return 0, fmt.Errorf("protocol: version number too large")
		}
		if x != y {
			if x < y {
				return -1, nil
			}
			return 1, nil
		}
	}
	return comparePre(ma[4], mb[4]), nil
}

// comparePre orders pre-release fields: none outranks any; otherwise field by field, numeric fields numerically
// and below alphanumeric ones, a shorter list below a longer one that starts the same.
func comparePre(a, b string) int {
	switch {
	case a == b:
		return 0
	case a == "":
		return 1
	case b == "":
		return -1
	}
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if c := compareIdent(pa[i], pb[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(pa) < len(pb):
		return -1
	case len(pa) > len(pb):
		return 1
	}
	return 0
}

func compareIdent(a, b string) int {
	na, ea := strconv.ParseUint(a, 10, 64)
	nb, eb := strconv.ParseUint(b, 10, 64)
	switch {
	case ea == nil && eb == nil:
		if na < nb {
			return -1
		} else if na > nb {
			return 1
		}
		return 0
	case ea == nil:
		return -1
	case eb == nil:
		return 1
	}
	return strings.Compare(a, b)
}
