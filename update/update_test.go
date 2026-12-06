// SPDX-License-Identifier: Apache-2.0

//go:build !windows

// Self-update installs into the Linux layout (update/layout) and ships only in the Linux agent (README, Platforms).

package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"withmestra.com/agent/protocol"
	"withmestra.com/agent/update/layout"
)

const platform = "linux-amd64"

type fakeSource struct {
	env   protocol.Envelope
	have  bool
	err   error
	calls atomic.Int32
}

func (f *fakeSource) Release(context.Context, string) (protocol.Envelope, bool, error) {
	f.calls.Add(1)
	return f.env, f.have, f.err
}

// fakeBuild is a tiny stand-in for a new agent: the updater only moves its bytes around.
func fakeBuild(version string) []byte {
	return []byte("#!/bin/sh\n# fake agent " + version + "\n")
}

func shaOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

type rig struct {
	t      *testing.T
	root   string
	key    ed25519.PrivateKey
	pub    ed25519.PublicKey
	src    *fakeSource
	srv    *httptest.Server
	files  map[string][]byte
	hits   atomic.Int32
	l      layout.Layout
	hook   func(string) error
	opened int
}

// newRig installs version 1.0.0 as the current one.
func newRig(t *testing.T) *rig {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, root: t.TempDir(), key: key, pub: pub, src: &fakeSource{}, files: map[string][]byte{}}
	r.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.hits.Add(1)
		b, ok := r.files[q.URL.Path]
		if !ok {
			http.NotFound(w, q)
			return
		}
		http.ServeContent(w, q, "", time.Time{}, strings.NewReader(string(b)))
	}))
	t.Cleanup(r.srv.Close)
	r.l = layout.Layout{Root: r.root}
	r.install("1.0.0")
	if err := r.l.Flip("1.0.0"); err != nil {
		t.Fatal(err)
	}
	return r
}

// install puts a complete version on disk the way an earlier update would have.
func (r *rig) install(v string) {
	r.t.Helper()
	if err := os.MkdirAll(r.l.VersionDir(v), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(r.l.Binary(v), fakeBuild(v), 0o755); err != nil {
		r.t.Fatal(err)
	}
}

// offer makes the server offer a release of the given version, signed with the rig's key.
func (r *rig) offer(v string) protocol.Release {
	r.t.Helper()
	b := fakeBuild(v)
	r.files["/agent-"+v] = b
	rel := protocol.Release{Version: v, Platform: platform, URL: r.srv.URL + "/agent-" + v, SHA256: shaOf(b), Size: int64(len(b))}
	r.sign(rel)
	return rel
}

func (r *rig) sign(rel protocol.Release) {
	r.t.Helper()
	env, err := protocol.SealRelease(r.key, rel)
	if err != nil {
		r.t.Fatal(err)
	}
	r.src.env, r.src.have = env, true
}

func (r *rig) updater(version string, hook func(string) error) *Updater {
	return New(Options{Client: r.src, HTTP: r.srv.Client(), ReleaseKeys: []ed25519.PublicKey{r.pub}, Platform: platform,
		Version: version, Root: r.root, Hook: hook})
}

// assertNothingInstalled checks that a refused release left the layout as it was.
func (r *rig) assertNothingInstalled() {
	r.t.Helper()
	if v, ok := r.l.Current(); !ok || v != "1.0.0" {
		r.t.Errorf("current is %q, want 1.0.0", v)
	}
	if _, ok := r.l.Record(); ok {
		r.t.Error("an update record was written")
	}
	entries, _ := os.ReadDir(filepath.Join(r.root, layout.VersionsDir))
	for _, e := range entries {
		if e.Name() != "1.0.0" {
			r.t.Errorf("versions/%s was left behind", e.Name())
		}
	}
}

func TestHappyPathInstallsAndFlipsCurrent(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	rel := r.offer("1.1.0")
	u := r.updater("1.0.0", nil)
	if !u.Enabled() {
		t.Fatal("updater is not enabled")
	}
	installed, err := u.Check(context.Background())
	if err != nil || !installed {
		t.Fatalf("Check = %v, %v", installed, err)
	}
	if v, _ := r.l.Current(); v != "1.1.0" || !r.l.Complete("1.1.0") {
		t.Fatalf("current is %q", v)
	}
	got, err := os.ReadFile(r.l.Binary("1.1.0"))
	if err != nil || shaOf(got) != rel.SHA256 {
		t.Fatalf("installed file differs: %v", err)
	}
	rec, ok := r.l.Record()
	if !ok || rec != (layout.Record{State: layout.StatePending, From: "1.0.0", To: "1.1.0"}) {
		t.Fatalf("record = %+v, %v", rec, ok)
	}
	if st := u.Status(); st.State != "installing" || st.Version != "1.1.0" {
		t.Errorf("status = %+v", st)
	}

	// The new version starts, proves itself and confirms; the version it replaced is kept.
	n := r.updater("1.1.0", nil)
	if !n.Pending() {
		t.Fatal("the new version should be pending")
	}
	if st := n.Status(); st.State != "pending" || st.Version != "1.1.0" {
		t.Errorf("status while pending = %+v", st)
	}
	if err := n.ConfirmHealthy(); err != nil {
		t.Fatal(err)
	}
	if st := n.Status(); st.State != "idle" {
		t.Errorf("status after confirming = %+v", st)
	}
	if n.Pending() {
		t.Error("still pending after ConfirmHealthy")
	}
	if rec, _ := r.l.Record(); rec.State != layout.StateGood {
		t.Errorf("state = %q", rec.State)
	}
	if !r.l.Complete("1.0.0") || !r.l.Complete("1.1.0") {
		t.Error("the previous version must stay as the way back")
	}
	if err := n.ConfirmHealthy(); err != nil { // idempotent
		t.Error(err)
	}
}

func TestConfirmPrunesOlderVersionsAndStages(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.install("0.9.0")
	if err := os.MkdirAll(r.l.Stage("1.0.5"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.offer("1.1.0")
	if _, err := r.updater("1.0.0", nil).Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := r.updater("1.1.0", nil).ConfirmHealthy(); err != nil {
		t.Fatal(err)
	}
	var left []string
	entries, _ := os.ReadDir(filepath.Join(r.root, layout.VersionsDir))
	for _, e := range entries {
		left = append(left, e.Name())
	}
	if strings.Join(left, " ") != "1.0.0 1.1.0" {
		t.Errorf("versions left: %v", left)
	}
}

// The version the package installed is never pruned, even two updates later: the package owns its files.
func TestConfirmKeepsThePackagedVersion(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.install("0.9.0")
	if err := os.Symlink(filepath.Join(layout.VersionsDir, "0.9.0", layout.BinaryName), filepath.Join(r.root, layout.PackagedLink)); err != nil {
		t.Fatal(err)
	}
	r.offer("1.1.0")
	if _, err := r.updater("1.0.0", nil).Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := r.updater("1.1.0", nil).ConfirmHealthy(); err != nil {
		t.Fatal(err)
	}
	var left []string
	entries, _ := os.ReadDir(filepath.Join(r.root, layout.VersionsDir))
	for _, e := range entries {
		left = append(left, e.Name())
	}
	if strings.Join(left, " ") != "0.9.0 1.0.0 1.1.0" {
		t.Errorf("versions left: %v, want the packaged 0.9.0 kept", left)
	}
}

func TestRefusedReleasesInstallNothing(t *testing.T) {
	t.Parallel()
	good := func(r *rig) protocol.Release { return r.offer("1.1.0") }
	cases := map[string]func(r *rig){
		"signed by another key": func(r *rig) {
			rel := good(r)
			_, other, _ := ed25519.GenerateKey(nil)
			env, _ := protocol.SealRelease(other, rel)
			r.src.env = env
		},
		"signed with a server key's prefix": func(r *rig) {
			good(r)
			env, _ := protocol.SealConfig(r.key, protocol.Config{})
			r.src.env = env
		},
		"payload altered": func(r *rig) {
			good(r)
			r.src.env.Payload = protocol.Encode([]byte(`{"version":"9.9.9"}`))
		},
		"wrong platform": func(r *rig) {
			rel := good(r)
			rel.Platform = "linux-arm64"
			r.sign(rel)
		},
		"hash mismatch": func(r *rig) {
			rel := good(r)
			rel.SHA256 = strings.Repeat("0", 64)
			r.sign(rel)
		},
		"size mismatch": func(r *rig) {
			rel := good(r)
			rel.Size++
			r.sign(rel)
		},
		"unsafe version": func(r *rig) {
			rel := good(r)
			rel.Version = "../../etc"
			r.sign(rel)
		},
		"plain http address": func(r *rig) {
			rel := good(r)
			rel.URL = "http://example.com/agent"
			r.sign(rel)
		},
		"download missing": func(r *rig) {
			rel := good(r)
			rel.URL = r.srv.URL + "/nothing"
			r.sign(rel)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			mutate(r)
			installed, err := r.updater("1.0.0", nil).Check(context.Background())
			if installed || err == nil {
				t.Fatalf("Check = %v, %v; want a refusal", installed, err)
			}
			r.assertNothingInstalled()
		})
	}
}

func TestNotNewerIsNotInstalled(t *testing.T) {
	t.Parallel()
	for _, v := range []string{"1.0.0", "0.9.0", "1.0.0-rc.1", "1.0.0+build7"} {
		t.Run(v, func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			r.offer(v)
			installed, err := r.updater("1.0.0", nil).Check(context.Background())
			if installed || err != nil {
				t.Fatalf("Check = %v, %v", installed, err)
			}
			if r.hits.Load() != 0 {
				t.Error("an older release was downloaded")
			}
			r.assertNothingInstalled()
		})
	}
}

func TestNoReleaseIsQuiet(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	installed, err := r.updater("1.0.0", nil).Check(context.Background())
	if installed || err != nil {
		t.Fatalf("Check = %v, %v", installed, err)
	}
	r.assertNothingInstalled()
}

func TestServerErrorIsFailed(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.src.err = errors.New("boom")
	u := r.updater("1.0.0", nil)
	if _, err := u.Check(context.Background()); err == nil {
		t.Fatal("no error")
	}
	if st := u.Status(); st.State != "failed" {
		t.Errorf("status = %+v", st)
	}
}

func TestNoReleaseKeysMeansOff(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.offer("1.1.0")
	u := New(Options{Client: r.src, Platform: platform, Version: "1.0.0", Root: r.root})
	if u.Enabled() {
		t.Error("enabled with no keys")
	}
	if _, err := u.Check(context.Background()); !errors.Is(err, ErrNoReleaseKeys) {
		t.Errorf("err = %v", err)
	}
	if st := u.Status(); st.State != "off" {
		t.Errorf("status = %+v", st)
	}
	if r.src.calls.Load() != 0 {
		t.Error("asked the server for a release with no key to check it")
	}
}

func TestOffWithoutLayoutOrVersion(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.offer("1.1.0")
	keys := []ed25519.PublicKey{r.pub}
	for name, o := range map[string]Options{
		"dev build":  {Client: r.src, ReleaseKeys: keys, Platform: platform, Version: "dev", Root: r.root},
		"no layout":  {Client: r.src, ReleaseKeys: keys, Platform: platform, Version: "1.0.0", Root: t.TempDir()},
		"no root":    {Client: r.src, ReleaseKeys: keys, Platform: platform, Version: "1.0.0"},
		"v prefixed": {Client: r.src, ReleaseKeys: keys, Platform: platform, Version: "v1.0.0", Root: r.root},
	} {
		u := New(o)
		if _, err := u.Check(context.Background()); err == nil || u.Enabled() || u.Status().State != "off" {
			t.Errorf("%s: err %v, enabled %v, status %+v", name, err, u.Enabled(), u.Status())
		}
	}
	if r.src.calls.Load() != 0 {
		t.Error("asked for a release")
	}
}

func TestInterruptedDownloadResumes(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	big := []byte(strings.Repeat("0123456789abcdef", 4096))
	r.files["/big"] = big
	rel := protocol.Release{Version: "1.2.0", Platform: platform, URL: r.srv.URL + "/big", SHA256: shaOf(big), Size: int64(len(big))}
	r.sign(rel)

	// A first attempt that dies half way leaves the partial file in the staging directory.
	half := len(big) / 2
	stage := r.l.Stage("1.2.0")
	if err := os.MkdirAll(stage, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, layout.BinaryName)+".part", big[:half], 0o600); err != nil {
		t.Fatal(err)
	}
	var ranges []string
	r.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		ranges = append(ranges, q.Header.Get("Range"))
		http.ServeContent(w, q, "", time.Time{}, strings.NewReader(string(big)))
	})
	installed, err := r.updater("1.0.0", nil).Check(context.Background())
	if err != nil || !installed {
		t.Fatalf("Check = %v, %v", installed, err)
	}
	if len(ranges) != 1 || ranges[0] != "bytes="+strconv.Itoa(half)+"-" {
		t.Errorf("requests %q; want one range request from byte %d", ranges, half)
	}
	if got, _ := os.ReadFile(r.l.Binary("1.2.0")); string(got) != string(big) {
		t.Error("installed file differs")
	}
}

func TestCrashAfterEveryFileOperationLeavesACompleteCurrent(t *testing.T) {
	t.Parallel()
	// Count the operations of a clean run first.
	steps := 0
	{
		r := newRig(t)
		r.offer("1.1.0")
		if _, err := r.updater("1.0.0", func(string) error { steps++; return nil }).Check(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if steps < 6 {
		t.Fatalf("only %d seams reached", steps)
	}
	for crashAt := 1; crashAt <= steps; crashAt++ {
		t.Run(fmt.Sprintf("crash at operation %d", crashAt), func(t *testing.T) {
			t.Parallel()
			r := newRig(t)
			r.offer("1.1.0")
			n := 0
			var at string
			hook := func(step string) error {
				if n++; n == crashAt {
					at = step
					return errors.New("crash")
				}
				return nil
			}
			installed, err := r.updater("1.0.0", hook).Check(context.Background())
			if installed || err == nil {
				t.Fatalf("Check = %v, %v; the crash must surface", installed, err)
			}
			assertCurrentIsComplete(t, r, at)

			// The launcher, starting after the crash, runs a complete version.
			path, problems := r.l.Prepare()
			if path == "" || len(problems) != 0 {
				t.Fatalf("Prepare = %q, %v", path, problems)
			}
			if st, err := os.Stat(path); err != nil || st.Mode().Perm()&0o111 == 0 {
				t.Fatalf("launcher would run %s: %v", path, err)
			}

			// The next check, with no crash, finishes the job.
			installed, err = r.updater("1.0.0", nil).Check(context.Background())
			if err != nil || !installed {
				t.Fatalf("second Check = %v, %v", installed, err)
			}
			if v, _ := r.l.Current(); v != "1.1.0" || !r.l.Complete(v) {
				t.Fatalf("current = %q", v)
			}
		})
	}
}

func assertCurrentIsComplete(t *testing.T, r *rig, at string) {
	t.Helper()
	v, ok := r.l.Current()
	if !ok || !r.l.Complete(v) {
		t.Fatalf("after a crash at %q, current is %q (ok %v) and not a complete version", at, v, ok)
	}
	// The link itself resolves to an executable file.
	st, err := os.Stat(filepath.Join(r.root, layout.CurrentLink))
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 || st.Size() == 0 {
		t.Fatalf("after a crash at %q, current does not resolve to an executable: %v", at, err)
	}
}

func TestRolledBackVersionIsNotOfferedAgain(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.offer("1.1.0")
	if err := r.l.WriteRecord(layout.Record{State: layout.StateRolledBack, From: "1.0.0", To: "1.1.0", Attempts: 3}); err != nil {
		t.Fatal(err)
	}
	installed, err := r.updater("1.0.0", nil).Check(context.Background())
	if installed || err != nil || r.hits.Load() != 0 {
		t.Fatalf("Check = %v, %v, %d downloads", installed, err, r.hits.Load())
	}
	// A newer one is welcome.
	r.offer("1.1.1")
	if installed, err := r.updater("1.0.0", nil).Check(context.Background()); err != nil || !installed {
		t.Fatalf("Check = %v, %v", installed, err)
	}
}

func TestSecondUpdateBeforeConfirmKeepsTheGoodVersionAsFrom(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.offer("1.1.0")
	if _, err := r.updater("1.0.0", nil).Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.offer("1.2.0")
	if _, err := r.updater("1.1.0", nil).Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rec, _ := r.l.Record(); rec.From != "1.0.0" || rec.To != "1.2.0" || rec.Attempts != 0 {
		t.Errorf("record = %+v", rec)
	}
}

func TestParseKeys(t *testing.T) {
	t.Parallel()
	pub, _, _ := ed25519.GenerateKey(nil)
	text := protocol.EncodePublicKey(pub)
	keys, err := ParseKeys(" " + text + ", ,")
	if err != nil || len(keys) != 1 || !keys[0].Equal(pub) {
		t.Fatalf("ParseKeys = %v, %v", keys, err)
	}
	if keys, err := ParseKeys(""); err != nil || len(keys) != 0 {
		t.Errorf("empty: %v, %v", keys, err)
	}
	if _, err := ParseKeys("nonsense"); err == nil {
		t.Error("accepted a bad key")
	}
}

func TestRootOf(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	root, ok := RootOf(r.l.Binary("1.0.0"))
	want, _ := filepath.EvalSymlinks(r.root)
	if !ok || root != want {
		t.Errorf("RootOf = %q, %v; want %q", root, ok, want)
	}
	if root, ok := RootOf(filepath.Join(r.root, layout.CurrentLink)); !ok || root != want {
		t.Errorf("through the link: %q, %v", root, ok)
	}
	other := filepath.Join(t.TempDir(), "mestra-agent")
	os.WriteFile(other, []byte("x"), 0o755)
	if _, ok := RootOf(other); ok {
		t.Error("a binary outside the layout has no root")
	}
}

func TestInstalledCopyThatDiffersFromTheReleaseIsFetchedAgain(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	rel := r.offer("1.1.0")
	r.install("1.1.0") // a complete directory with other bytes: damaged, or left by something else
	if err := os.WriteFile(r.l.Binary("1.1.0"), []byte("not the build"), 0o755); err != nil {
		t.Fatal(err)
	}
	if installed, err := r.updater("1.0.0", nil).Check(context.Background()); err != nil || !installed {
		t.Fatalf("Check = %v, %v", installed, err)
	}
	got, _ := os.ReadFile(r.l.Binary("1.1.0"))
	if shaOf(got) != rel.SHA256 {
		t.Error("the damaged copy was reused")
	}
}

func TestIntactInstalledCopyIsReusedWithoutDownloading(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.offer("1.1.0")
	r.install("1.1.0") // what a crash after the install step leaves
	if installed, err := r.updater("1.0.0", nil).Check(context.Background()); err != nil || !installed {
		t.Fatalf("Check = %v, %v", installed, err)
	}
	if r.hits.Load() != 0 {
		t.Error("downloaded a version that was already installed")
	}
}

func TestNoRoomMeansNoDownload(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	rel := r.offer("1.1.0")
	u := New(Options{Client: r.src, HTTP: r.srv.Client(), ReleaseKeys: []ed25519.PublicKey{r.pub}, Platform: platform,
		Version: "1.0.0", Root: r.root, FreeBytes: func(string) (int64, error) { return rel.Size - 1, nil }})
	if installed, err := u.Check(context.Background()); installed || err == nil || !strings.Contains(err.Error(), "free") {
		t.Fatalf("Check = %v, %v", installed, err)
	}
	if r.hits.Load() != 0 {
		t.Error("started a download that cannot fit")
	}
	r.assertNothingInstalled()
	// A reading that fails does not stop an update.
	u = New(Options{Client: r.src, HTTP: r.srv.Client(), ReleaseKeys: []ed25519.PublicKey{r.pub}, Platform: platform,
		Version: "1.0.0", Root: r.root, FreeBytes: func(string) (int64, error) { return 0, errors.New("no statfs") }})
	if installed, err := u.Check(context.Background()); err != nil || !installed {
		t.Fatalf("Check = %v, %v", installed, err)
	}
}
