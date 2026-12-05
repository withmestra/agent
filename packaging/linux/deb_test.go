// SPDX-License-Identifier: Apache-2.0

// Package packaging tests the Linux package. The test builds the .deb with scripts/package-deb.sh, so it needs
// dpkg-deb and either a network (the script runs nfpm with go run) or an nfpm on the PATH; without dpkg-deb it
// is skipped.
package packaging

import (
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden file")

// listing turns `dpkg-deb -c` output into one line per entry: mode, owner, path and, for a link, its target.
// Sizes and times are left out because they change from build to build.
func listing(out string) string {
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.Fields(l)
		if len(f) < 6 {
			continue
		}
		entry := f[5]
		if len(f) >= 8 && f[6] == "->" {
			entry += " -> " + f[7]
		}
		mode := f[0]
		if strings.HasPrefix(mode, "l") {
			mode = "l" // nfpm gives links no permission bits worth pinning
		}
		lines = append(lines, mode+" "+f[1]+" "+entry)
	}
	return strings.Join(lines, "\n") + "\n"
}

func TestDebContents(t *testing.T) {
	t.Parallel()
	dpkg, err := exec.LookPath("dpkg-deb")
	if err != nil {
		t.Skip("dpkg-deb is not installed")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	cmd := exec.Command(filepath.Join(root, "scripts", "package-deb.sh"), "1.2.3", "arm64", out)
	cmd.Dir = root
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("package-deb.sh: %v\n%s", err, b)
	}
	deb := filepath.Join(out, "mestra-agent_1.2.3_arm64.deb")

	b, err := exec.Command(dpkg, "-c", deb).Output()
	if err != nil {
		t.Fatal(err)
	}
	got := listing(string(b))
	golden := filepath.Join("testdata", "deb-contents.golden")
	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("package contents differ from %s (run with -update to accept):\n--- got\n%s--- want\n%s", golden, got, want)
	}

	// The units in the package are the ones in the repository, byte for byte.
	dir := t.TempDir()
	if b, err := exec.Command(dpkg, "-x", deb, dir).CombinedOutput(); err != nil {
		t.Fatalf("dpkg-deb -x: %v\n%s", err, b)
	}
	for _, u := range []string{"mestra-agent.service", "mestra-agent-kiosk.service"} {
		packaged, err1 := os.ReadFile(filepath.Join(dir, "lib", "systemd", "system", u))
		source, err2 := os.ReadFile(filepath.Join("..", "..", "packaging", "linux", u))
		if err1 != nil || err2 != nil || string(packaged) != string(source) {
			t.Errorf("%s in the package differs from the source (%v, %v)", u, err1, err2)
		}
	}

	// The control data: dependencies and the maintainer scripts, which must be valid shell.
	info, err := exec.Command(dpkg, "-f", deb, "Depends").Output()
	if err != nil {
		t.Fatal(err)
	}
	if want := "systemd (>= 247), cage, chromium, wireplumber | alsa-utils, wlr-randr"; strings.TrimSpace(string(info)) != want {
		t.Errorf("Depends = %q, want %q", info, want)
	}
}

func TestMaintainerScriptsAreValidShell(t *testing.T) {
	t.Parallel()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	for _, s := range []string{"postinstall.sh", "preremove.sh", "postremove.sh"} {
		if b, err := exec.Command(sh, "-n", s).CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", s, err, b)
		}
	}
}

// The postinstall changes the boot target only through `mestra-agent setup --kiosk`, never by itself.
func TestPostinstallNeverSetsTheBootTarget(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("postinstall.sh")
	if err != nil {
		t.Fatal(err)
	}
	code := regexp.MustCompile(`(?m)^\s*#.*$`).ReplaceAllString(string(b), "")
	if strings.Contains(code, "set-default") {
		t.Error("postinstall.sh sets the default boot target; only `mestra-agent setup --kiosk` may")
	}
}
