// SPDX-License-Identifier: Apache-2.0

// Package update replaces the running agent with a newer signed build and keeps a bad build from bricking the
// screen.
//
// The updater asks the server for a release, checks the release's signature against the release keys this
// build trusts, downloads the file, checks its size and hash, installs it as a new version beside the others,
// records the update as pending and points the current link at it. The agent then exits so the service manager
// starts it again through the launcher. The launcher counts starts of a pending version and goes back to the
// previous one when the new one does not confirm itself (ConfirmHealthy) in time. See package layout.
package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"withmestra.com/agent/internal/diskfree"
	"withmestra.com/agent/internal/fetch"
	"withmestra.com/agent/protocol"
	"withmestra.com/agent/update/layout"
)

var (
	// ErrNoReleaseKeys is returned when the build trusts no release key: such an agent never updates itself.
	ErrNoReleaseKeys = errors.New("update: this build has no release keys")
	// ErrNotInstalled is returned when the agent is not running from the versioned layout (a development run,
	// or a package that does not use the launcher).
	ErrNotInstalled = errors.New("update: the agent is not installed in a versioned layout")
	// ErrDevBuild is returned when the agent's own version is not a release version.
	ErrDevBuild = errors.New("update: this build has no release version")
)

// Source is the server's release route. *client.Client implements it.
type Source interface {
	Release(ctx context.Context, platform string) (env protocol.Envelope, ok bool, err error)
}

// Options configure an Updater.
type Options struct {
	// Client asks the server for releases.
	Client Source
	// HTTP downloads the release file. Default http.DefaultClient.
	HTTP *http.Client
	// ReleaseKeys are the keys that may sign a release. None means no updates.
	ReleaseKeys []ed25519.PublicKey
	// Platform is "<os>-<arch>", for example "linux-amd64".
	Platform string
	// Version is the version of the running agent.
	Version string
	// Root is the install root (see package layout).
	Root string
	// FreeBytes reports the free space under a directory. Default: the real file system. A download is not
	// started when the build will not fit.
	FreeBytes func(dir string) (int64, error)
	// Hook is a test seam called after each file operation (see layout.Layout.Hook).
	Hook func(step string) error
}

// Updater checks for releases and installs them.
type Updater struct {
	o Options
	l layout.Layout

	mu     sync.Mutex
	status protocol.UpdateStatus
}

// New returns an Updater. It never fails: an updater that cannot work reports so from Enabled and Check.
func New(o Options) *Updater {
	if o.HTTP == nil {
		o.HTTP = http.DefaultClient
	}
	u := &Updater{o: o, l: layout.Layout{Root: o.Root, Hook: o.Hook}}
	u.set("idle", "")
	if u.disabled() != nil {
		u.set("off", "")
	}
	return u
}

func (u *Updater) disabled() error {
	switch {
	case len(u.o.ReleaseKeys) == 0:
		return ErrNoReleaseKeys
	case u.o.Client == nil || u.o.Root == "":
		return ErrNotInstalled
	case !layout.SafeVersion(u.o.Version):
		return ErrDevBuild
	}
	if _, ok := u.l.Current(); !ok {
		return ErrNotInstalled
	}
	return nil
}

// Enabled reports whether Check can do anything.
func (u *Updater) Enabled() bool { return u.disabled() == nil }

// Status is the update state for the heartbeat: off, idle, downloading, installing or failed.
func (u *Updater) Status() protocol.UpdateStatus {
	u.mu.Lock()
	st := u.status
	u.mu.Unlock()
	if st.State == "idle" && u.Pending() {
		return protocol.UpdateStatus{State: "pending", Version: u.o.Version} // installed, not yet confirmed
	}
	return st
}

func (u *Updater) set(state, version string) {
	u.mu.Lock()
	u.status = protocol.UpdateStatus{State: state, Version: version}
	u.mu.Unlock()
}

// Pending reports whether the running version is an update that has not confirmed itself yet.
func (u *Updater) Pending() bool {
	r, ok := u.l.Record()
	return ok && r.State == layout.StatePending && r.To == u.o.Version
}

// ConfirmHealthy records that the running version works, so the launcher stops counting its starts and the
// older versions can go. It does nothing when the running version is not a pending update.
func (u *Updater) ConfirmHealthy() error {
	r, ok := u.l.Record()
	if !ok || r.State != layout.StatePending || r.To != u.o.Version {
		return nil
	}
	r.State = layout.StateGood
	if err := u.l.WriteRecord(r); err != nil {
		return err
	}
	keep := []string{u.o.Version}
	if cur, ok := u.l.Current(); ok {
		keep = append(keep, cur)
	}
	// The version it replaced stays, as the way back for the next bad update, and so does the version the
	// package installed: its files belong to the package.
	keep = append(keep, r.From)
	if pkg, ok := u.l.Packaged(); ok {
		keep = append(keep, pkg)
	}
	return u.l.Prune(keep...)
}

// Check asks the server for a release and installs it when it is newer than the running version. It returns
// true when a new version was installed and the agent should exit so it starts again: the exit code is 75.
func (u *Updater) Check(ctx context.Context) (installed bool, err error) {
	if err := u.disabled(); err != nil {
		return false, err
	}
	u.set("idle", "")
	defer func() {
		if err != nil && ctx.Err() == nil {
			u.set("failed", u.Status().Version)
		}
	}()
	env, ok, err := u.o.Client.Release(ctx, u.o.Platform)
	if err != nil {
		return false, fmt.Errorf("update: ask for a release: %w", err)
	}
	if !ok {
		return false, nil
	}
	rel, err := u.verify(env)
	if err != nil {
		return false, err
	}
	if newer, err := u.worthInstalling(rel); err != nil || !newer {
		return false, err
	}
	if err := u.install(ctx, rel); err != nil {
		return false, err
	}
	return true, nil
}

// verify opens the envelope with the release keys and checks the release is for this platform.
func (u *Updater) verify(env protocol.Envelope) (protocol.Release, error) {
	var rel protocol.Release
	if err := protocol.OpenRelease(env, u.o.ReleaseKeys, &rel); err != nil {
		return rel, fmt.Errorf("update: refusing a release: %w", err)
	}
	if err := rel.Validate(); err != nil {
		return rel, fmt.Errorf("update: refusing a release: %w", err)
	}
	if rel.Platform != u.o.Platform {
		return rel, fmt.Errorf("update: refusing a release for %s: this device is %s", rel.Platform, u.o.Platform)
	}
	return rel, nil
}

// worthInstalling is false for a release that is not newer than the running version, and for the version the
// launcher rolled back from (the server may keep offering it).
func (u *Updater) worthInstalling(rel protocol.Release) (bool, error) {
	c, err := protocol.CompareVersions(rel.Version, u.o.Version)
	if err != nil {
		return false, fmt.Errorf("update: %w", err)
	}
	if c <= 0 {
		return false, nil
	}
	if r, ok := u.l.Record(); ok && r.State == layout.StateRolledBack && r.To == rel.Version {
		return false, nil
	}
	return true, nil
}

func (u *Updater) install(ctx context.Context, rel protocol.Release) error {
	v := rel.Version
	if u.l.Complete(v) && !u.sameAsRelease(v, rel) {
		os.RemoveAll(u.l.VersionDir(v)) // not what the release describes: fetch it again
	}
	if !u.l.Complete(v) {
		if err := u.roomFor(rel.Size); err != nil {
			return err
		}
		u.set("downloading", v)
		stage := u.l.Stage(v)
		dst := filepath.Join(stage, layout.BinaryName)
		sum, size, err := fetch.Download(ctx, u.o.HTTP, rel.URL, dst, rel.SHA256, rel.Size)
		if err != nil {
			os.Remove(stage) // only goes when nothing is kept to resume
			return fmt.Errorf("update: download %s: %w", v, err)
		}
		if size != rel.Size || !strings.EqualFold(sum, rel.SHA256) {
			os.RemoveAll(stage)
			return fmt.Errorf("update: the download of %s is %d bytes with sha256 %s; the release says %d bytes and %s",
				v, size, sum, rel.Size, rel.SHA256)
		}
		u.set("installing", v)
		if err := u.l.Commit(v); err != nil {
			return fmt.Errorf("update: install %s: %w", v, err)
		}
	}
	u.set("installing", v)
	from := u.o.Version
	if r, ok := u.l.Record(); ok && r.State == layout.StatePending && r.From != "" {
		from = r.From // an update that never confirmed is not a place to come back to
	}
	if err := u.l.WriteRecord(layout.Record{State: layout.StatePending, From: from, To: v}); err != nil {
		return fmt.Errorf("update: record %s: %w", v, err)
	}
	if err := u.l.Flip(v); err != nil {
		return fmt.Errorf("update: switch to %s: %w", v, err)
	}
	return nil
}

// sameAsRelease reports whether the installed version v is the file the release describes.
func (u *Updater) sameAsRelease(v string, rel protocol.Release) bool {
	f, err := os.Open(u.l.Binary(v))
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return err == nil && n == rel.Size && hex.EncodeToString(h.Sum(nil)) == strings.ToLower(rel.SHA256)
}

// roomFor refuses a download that cannot fit. A free-space reading that fails does not stop the update.
func (u *Updater) roomFor(size int64) error {
	free := u.o.FreeBytes
	if free == nil {
		free = diskfree.Avail
	}
	if n, err := free(u.o.Root); err == nil && n < size {
		return fmt.Errorf("update: %d bytes free under %s, the new version needs %d", n, u.o.Root, size)
	}
	return nil
}

// RootOf finds the install root from the path of the running executable
// (<root>/versions/<version>/mestra-agent). ok is false for any other layout.
func RootOf(exe string) (root string, ok bool) {
	real, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return "", false
	}
	vdir := filepath.Dir(real)
	if filepath.Base(real) != layout.BinaryName || filepath.Base(filepath.Dir(vdir)) != layout.VersionsDir {
		return "", false
	}
	return filepath.Dir(filepath.Dir(vdir)), true
}
