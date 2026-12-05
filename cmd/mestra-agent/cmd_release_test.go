// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"withmestra.com/agent/agent"
	"withmestra.com/agent/client"
	"withmestra.com/agent/fakeserver"
	"withmestra.com/agent/protocol"
	"withmestra.com/agent/update"
)

func runCmd(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

// A fork makes a key, signs a build, and the agent that trusts that key accepts the result.
func TestReleaseKeygenAndSignMakeAnEnvelopeTheUpdaterAccepts(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "release.key")
	code, out, errs := runCmd("release", "keygen", "--out", keyFile)
	if code != 0 {
		t.Fatalf("keygen exit %d: %s", code, errs)
	}
	pubText := strings.TrimSpace(out)
	if b, err := os.ReadFile(keyFile + ".pub"); err != nil || strings.TrimSpace(string(b)) != pubText {
		t.Errorf("public key file: %q, %v", b, err)
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(keyFile); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("private key mode: %v, %v", st, err)
		}
	}
	// A key is never overwritten.
	before, _ := os.ReadFile(keyFile)
	if code, _, _ := runCmd("release", "keygen", "--out", keyFile); code == 0 {
		t.Error("keygen overwrote a key")
	}
	if after, _ := os.ReadFile(keyFile); !bytes.Equal(before, after) {
		t.Error("the key changed")
	}

	build := filepath.Join(dir, "agent")
	body := []byte("a tiny fake agent build")
	if err := os.WriteFile(build, body, 0o755); err != nil {
		t.Fatal(err)
	}
	code, out, errs = runCmd("release", "sign", "--key", keyFile, "--version", "0.2.0", "--platform", "linux-arm64",
		"--url", "https://cdn.example.com/agent-0.2.0", "--file", build)
	if code != 0 {
		t.Fatalf("sign exit %d: %s", code, errs)
	}
	var env protocol.Envelope
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("output is not an envelope: %v\n%s", err, out)
	}
	keys, err := update.ParseKeys(pubText)
	if err != nil {
		t.Fatal(err)
	}
	var rel protocol.Release
	if err := protocol.OpenRelease(env, keys, &rel); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	if rel.Version != "0.2.0" || rel.Platform != "linux-arm64" || rel.URL != "https://cdn.example.com/agent-0.2.0" ||
		rel.SHA256 != hex.EncodeToString(sum[:]) || rel.Size != int64(len(body)) {
		t.Errorf("release = %+v", rel)
	}
	// Another key does not open it.
	other, _, _ := ed25519.GenerateKey(nil)
	if err := protocol.OpenRelease(env, []ed25519.PublicKey{other}, &rel); err == nil {
		t.Error("opened with a key that did not sign it")
	}
}

func TestReleaseCommandRefusals(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "k")
	runCmd("release", "keygen", "--out", keyFile)
	build := filepath.Join(dir, "b")
	os.WriteFile(build, []byte("x"), 0o755)
	junk := filepath.Join(dir, "junk")
	os.WriteFile(junk, []byte("not a key\n"), 0o600)
	sign := func(key, version, url, file string) int {
		code, _, _ := runCmd("release", "sign", "--key", key, "--version", version, "--platform", "linux-amd64", "--url", url, "--file", file)
		return code
	}
	if c := sign(keyFile, "1.0.0", "https://x.example/a", build); c != 0 {
		t.Fatalf("a good sign exits %d", c)
	}
	for name, c := range map[string]int{
		"v prefix":    sign(keyFile, "v1.0.0", "https://x.example/a", build),
		"http url":    sign(keyFile, "1.0.0", "http://x.example/a", build),
		"not a key":   sign(junk, "1.0.0", "https://x.example/a", build),
		"no key file": sign(filepath.Join(dir, "none"), "1.0.0", "https://x.example/a", build),
		"no build":    sign(keyFile, "1.0.0", "https://x.example/a", filepath.Join(dir, "none")),
		"empty build": sign(keyFile, "1.0.0", "https://x.example/a", writeEmpty(t, dir)),
	} {
		if c == 0 {
			t.Errorf("%s: exit 0", name)
		}
	}
	for _, args := range [][]string{{"release"}, {"release", "bogus"}, {"release", "keygen"}, {"release", "sign"}} {
		if code, _, _ := runCmd(args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

func writeEmpty(t *testing.T, dir string) string {
	p := filepath.Join(dir, "empty")
	if err := os.WriteFile(p, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// installingUpdater is an updater that is on and installs a new version the first time it is asked.
type installingUpdater struct{ checks int }

func (u *installingUpdater) Enabled() bool { return true }
func (u *installingUpdater) Check(context.Context) (bool, error) {
	u.checks++
	return true, nil
}
func (u *installingUpdater) Pending() bool         { return false }
func (u *installingUpdater) ConfirmHealthy() error { return nil }
func (u *installingUpdater) Status() protocol.UpdateStatus {
	return protocol.UpdateStatus{State: "installing", Version: "9.9.9"}
}

// After an update is installed the agent exits with 75, so the service manager starts it again.
func TestRunExitsWith75AfterAnUpdate(t *testing.T) {
	t.Parallel()
	srv := fakeserver.New(fakeserver.Options{})
	ts := httptest.NewServer(http.HandlerFunc(srv.ServeHTTP))
	defer ts.Close()
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	clock := newFakeClock()
	upd := &installingUpdater{}
	var kiosk *recordingKiosk
	step := 0
	sleep := func(_ context.Context, d time.Duration) error {
		clock.advance(d)
		step++
		if step == 1 {
			if _, err := srv.Claim(kiosk.code()); err != nil {
				t.Error(err)
			}
		}
		if step > 200 {
			t.Error("the agent never updated")
			cancel()
			return ctx.Err()
		}
		return nil
	}
	var env runEnv
	env, kiosk = testEnv(clock, sleep)
	env.newUpdater = func(*client.Client, *http.Client) agent.Updater { return upd }

	var out, errb bytes.Buffer
	if code := runRun(ctx, []string{"--server", ts.URL, "--state", dir}, &out, &errb, env); code != 75 {
		t.Fatalf("exit %d, want 75; stderr:\n%s", code, errb.String())
	}
	if upd.checks != 1 {
		t.Errorf("%d checks", upd.checks)
	}
}

func TestLdflagsVersion(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"-s -w -X main.version=1.2.3":                   "1.2.3",
		"-X main.version=0.1.0-rc.1 -X other.x=y":       "0.1.0-rc.1",
		"-X notmain.version=1.0.0":                      "",
		`-X "main.version=2.0.0"`:                       "2.0.0",
		"-X withmestra.com/agent/update.CompiledKeys=k": "",
	} {
		if got, ok := ldflagsVersion(in); got != want || ok != (want != "") {
			t.Errorf("ldflagsVersion(%q) = %q, %v", in, got, ok)
		}
	}
}

func TestSignRefusesABuildMadeAsAnotherVersion(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("builds a program")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "p")
	os.Mkdir(src, 0o755)
	os.WriteFile(filepath.Join(src, "go.mod"), []byte("module p\n\ngo 1.26\n"), 0o644)
	os.WriteFile(filepath.Join(src, "main.go"), []byte("package main\n\nvar version = \"dev\"\n\nfunc main() { println(version) }\n"), 0o644)
	bin := filepath.Join(dir, "built")
	build := exec.Command("go", "build", "-ldflags", "-X main.version=3.0.0", "-o", bin, ".")
	build.Dir = src
	if out, err := build.CombinedOutput(); err != nil {
		t.Skipf("cannot build here: %v\n%s", err, out)
	}
	keyFile := filepath.Join(dir, "k")
	runCmd("release", "keygen", "--out", keyFile)
	sign := func(v string) int {
		c, _, _ := runCmd("release", "sign", "--key", keyFile, "--version", v, "--platform", "linux-amd64", "--url", "https://x.example/a", "--file", bin)
		return c
	}
	if sign("3.0.1") == 0 {
		t.Error("signed a 3.0.0 build as 3.0.1")
	}
	if sign("3.0.0") != 0 {
		t.Error("refused a build signed as its own version")
	}
}
