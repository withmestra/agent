// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"withmestra.com/agent/client"
	"withmestra.com/agent/devicekey"
	"withmestra.com/agent/fakeserver"
	"withmestra.com/agent/protocol"
	"withmestra.com/agent/state"
)

func newTestKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// syncRig is a paired device with a syncer talking to a fake server whose first key the test holds.
type syncRig struct {
	srv    *fakeserver.Server
	srvKey ed25519.PrivateKey
	clock  *fakeClock
	dir    *state.Dir
	id     string
	key    ed25519.PrivateKey
	url    string
	forged atomic.Pointer[protocol.Envelope] // when set, GET /config answers this envelope
	s      *Syncer
}

func newSyncRig(t *testing.T) *syncRig {
	t.Helper()
	r := &syncRig{clock: &fakeClock{t: epoch}, srvKey: newTestKey(t)}
	r.srv = fakeserver.New(fakeserver.Options{Now: r.clock.Now, ServerKey: r.srvKey})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if env := r.forged.Load(); env != nil && req.URL.Path == protocol.BasePath+"/config" {
			w.Header().Set("ETag", `"forged"`)
			_ = json.NewEncoder(w).Encode(env)
			return
		}
		r.srv.ServeHTTP(w, req)
	}))
	t.Cleanup(ts.Close)
	r.url = ts.URL
	d, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r.dir = d
	if r.key, err = devicekey.LoadOrCreate(d); err != nil {
		t.Fatal(err)
	}
	var code string
	sleep := func(ctx context.Context, _ time.Duration) error {
		_, err := r.srv.Claim(code)
		return err
	}
	if err := Pair(context.Background(), client.New(ts.URL, r.key, "", r.clock.Now), func(c string) { code = c }, d, sleep); err != nil {
		t.Fatal(err)
	}
	p, _, _ := LoadPairing(d)
	r.id = p.DeviceID
	r.s = NewSyncer(client.New(ts.URL, r.key, r.id, r.clock.Now), d)
	return r
}

var urlApp = protocol.App{Kind: protocol.AppURL, URL: "https://example.com/a"}

func (r *syncRig) set(t *testing.T, app protocol.App) int64 {
	t.Helper()
	seq, err := r.srv.SetConfig(r.id, app, protocol.Settings{})
	if err != nil {
		t.Fatal(err)
	}
	return seq
}

// forge makes the server answer with cfg signed by key.
func (r *syncRig) forge(t *testing.T, key ed25519.PrivateKey, cfg protocol.Config) {
	t.Helper()
	env, err := protocol.SealConfig(key, cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.forged.Store(&env)
}

func (r *syncRig) stored(t *testing.T) protocol.Config {
	t.Helper()
	cfg, ok, err := LoadConfig(r.dir)
	if err != nil || !ok {
		t.Fatalf("LoadConfig = %v, %v", ok, err)
	}
	return cfg
}

func TestFetchStoresFirstConfig(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	if _, ok, err := LoadConfig(r.dir); ok || err != nil {
		t.Fatalf("LoadConfig before = %v, %v", ok, err)
	}
	cfg, changed, err := r.s.Fetch(context.Background())
	if err != nil || !changed || cfg.Seq != 1 || cfg.DeviceID != r.id {
		t.Fatalf("Fetch = %+v, %v, %v", cfg, changed, err)
	}
	if got := r.stored(t); got.Seq != 1 || got.App.Kind != protocol.AppNone {
		t.Fatalf("stored = %+v", got)
	}
	if r.s.LastError() != "" {
		t.Fatalf("LastError = %q", r.s.LastError())
	}
}

func TestFetchNotModifiedKeepsStored(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	ctx := context.Background()
	if _, _, err := r.s.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	cfg, changed, err := r.s.Fetch(ctx)
	if err != nil || changed || cfg.Seq != 1 {
		t.Fatalf("second Fetch = %+v, %v, %v", cfg, changed, err)
	}
	r.set(t, urlApp)
	cfg, changed, err = r.s.Fetch(ctx)
	if err != nil || !changed || cfg.Seq != 2 || cfg.App.URL != urlApp.URL {
		t.Fatalf("third Fetch = %+v, %v, %v", cfg, changed, err)
	}
}

func TestFetchRefusesLowerOrEqualSeq(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	ctx := context.Background()
	r.set(t, urlApp)
	if _, _, err := r.s.Fetch(ctx); err != nil { // stores seq 2
		t.Fatal(err)
	}
	for _, seq := range []int64{1, 2} {
		r.forge(t, r.srvKey, protocol.Config{DeviceID: r.id, Seq: seq, App: protocol.App{Kind: protocol.AppNone}})
		cfg, changed, err := r.s.Fetch(ctx)
		if err == nil || changed || cfg.Seq != 2 {
			t.Fatalf("seq %d: Fetch = %+v, %v, %v", seq, cfg, changed, err)
		}
		if r.s.LastError() == "" {
			t.Fatalf("seq %d: no LastError", seq)
		}
		if got := r.stored(t); got.Seq != 2 || got.App.URL != urlApp.URL {
			t.Fatalf("seq %d: stored = %+v", seq, got)
		}
	}
}

func TestFetchRefusesUnknownKeyAndBadSignature(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	ctx := context.Background()
	if _, _, err := r.s.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	cfg := protocol.Config{DeviceID: r.id, Seq: 5, App: urlApp}
	r.forge(t, newTestKey(t), cfg) // a key we do not pin
	if _, changed, err := r.s.Fetch(ctx); !errors.Is(err, protocol.ErrUnknownKey) || changed {
		t.Fatalf("unknown key: %v, %v", err, changed)
	}
	env, _ := protocol.SealConfig(r.srvKey, cfg)
	env.Sig = protocol.Encode(make([]byte, ed25519.SignatureSize)) // right key, wrong signature
	r.forged.Store(&env)
	if _, changed, err := r.s.Fetch(ctx); !errors.Is(err, protocol.ErrBadSignature) || changed {
		t.Fatalf("bad signature: %v, %v", err, changed)
	}
	if r.s.LastError() == "" || r.stored(t).Seq != 1 {
		t.Fatalf("LastError = %q, stored = %+v", r.s.LastError(), r.stored(t))
	}
}

func TestFetchRefusesInvalidSettingsAndWrongDevice(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	ctx := context.Background()
	if _, _, err := r.s.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	bad := map[string]protocol.Config{
		"invalid app":  {DeviceID: r.id, Seq: 5, App: protocol.App{Kind: protocol.AppURL, URL: "javascript:alert(1)"}},
		"bad settings": {DeviceID: r.id, Seq: 5, App: urlApp, Settings: protocol.Settings{Timezone: "Not/AZone;"}},
		"other device": {DeviceID: "dev-someone-else", Seq: 5, App: urlApp},
	}
	for name, cfg := range bad {
		r.forge(t, r.srvKey, cfg)
		if _, changed, err := r.s.Fetch(ctx); err == nil || changed {
			t.Fatalf("%s: Fetch = %v, %v", name, changed, err)
		}
		if r.s.LastError() == "" || r.stored(t).Seq != 1 {
			t.Fatalf("%s: LastError = %q, stored = %+v", name, r.s.LastError(), r.stored(t))
		}
	}
	// A good config clears the recorded error.
	r.forge(t, r.srvKey, protocol.Config{DeviceID: r.id, Seq: 6, App: urlApp})
	if _, changed, err := r.s.Fetch(ctx); err != nil || !changed || r.s.LastError() != "" {
		t.Fatalf("good: %v, %v, LastError %q", changed, err, r.s.LastError())
	}
}

func TestRotationAdoptsNewKeys(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	ctx := context.Background()
	if _, _, err := r.s.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	k1, k2 := newTestKey(t), newTestKey(t)
	if err := r.srv.RotateKeys([]ed25519.PrivateKey{k1, k2}); err != nil {
		t.Fatal(err)
	}
	cfg, changed, err := r.s.Fetch(ctx) // signed by the old key, carries the new set
	if err != nil || !changed || len(cfg.ServerKeys) != 2 {
		t.Fatalf("rotation Fetch = %+v, %v, %v", cfg, changed, err)
	}
	p, _, _ := LoadPairing(r.dir)
	want := []string{protocol.EncodePublicKey(k1.Public().(ed25519.PublicKey)), protocol.EncodePublicKey(k2.Public().(ed25519.PublicKey))}
	if len(p.ServerKeys) != 2 || p.ServerKeys[0] != want[0] || p.ServerKeys[1] != want[1] || p.DeviceID != r.id || p.ServerURL != r.url {
		t.Fatalf("pairing after rotation = %+v", p)
	}
	// The server now signs with the new key only.
	r.set(t, urlApp)
	cfg, changed, err = r.s.Fetch(ctx)
	if err != nil || !changed || cfg.App.URL != urlApp.URL {
		t.Fatalf("after rotation Fetch = %+v, %v, %v", cfg, changed, err)
	}
	// The old key no longer verifies.
	r.forge(t, r.srvKey, protocol.Config{DeviceID: r.id, Seq: 99, App: protocol.App{Kind: protocol.AppNone}})
	if _, changed, err := r.s.Fetch(ctx); !errors.Is(err, protocol.ErrUnknownKey) || changed {
		t.Fatalf("old key: %v, %v", err, changed)
	}
}

func TestRotationRefusesBadKeyListWithoutPinning(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	ctx := context.Background()
	before, _, _ := LoadPairing(r.dir)
	r.forge(t, r.srvKey, protocol.Config{DeviceID: r.id, Seq: 5, App: urlApp, ServerKeys: []string{"nonsense"}})
	if _, changed, err := r.s.Fetch(ctx); err == nil || changed {
		t.Fatalf("Fetch = %v, %v", changed, err)
	}
	after, _, _ := LoadPairing(r.dir)
	if len(after.ServerKeys) != 1 || after.ServerKeys[0] != before.ServerKeys[0] {
		t.Fatalf("pairing changed: %+v", after)
	}
	if _, ok, _ := LoadConfig(r.dir); ok {
		t.Fatal("a refused first config was stored")
	}
}

func TestRotationCrashBetweenWritesIsRepaired(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	ctx := context.Background()
	if _, _, err := r.s.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	k1 := newTestKey(t)
	if err := r.srv.RotateKeys([]ed25519.PrivateKey{k1}); err != nil {
		t.Fatal(err)
	}
	// Simulate a crash after the config was stored but before pairing.json was updated: fetch it for real,
	// then put the old pairing back.
	p, _, _ := LoadPairing(r.dir)
	if _, _, err := r.s.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.dir.WriteJSON(PairingFile, p); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.s.Fetch(ctx); err != nil { // 304; the stored config's keys are adopted first
		t.Fatal(err)
	}
	if got, _, _ := LoadPairing(r.dir); len(got.ServerKeys) != 1 || got.ServerKeys[0] != protocol.EncodePublicKey(k1.Public().(ed25519.PublicKey)) {
		t.Fatalf("pairing = %+v", got)
	}
	r.set(t, urlApp)
	if _, changed, err := r.s.Fetch(ctx); err != nil || !changed {
		t.Fatalf("Fetch after repair: %v, %v", changed, err)
	}
}

func TestRestartLoadsStoredConfigWithNoNetwork(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	r.set(t, urlApp)
	if _, _, err := r.s.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	d2, err := state.Open(r.dir.Path())
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := LoadConfig(d2)
	if err != nil || !ok || got.Seq != 1+1 || got.App.URL != urlApp.URL {
		t.Fatalf("LoadConfig = %+v, %v, %v", got, ok, err)
	}
	// A syncer with the server gone still reports the stored config alongside the error.
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	s := NewSyncer(client.New(dead.URL, r.key, r.id, r.clock.Now), d2)
	cfg, changed, err := s.Fetch(context.Background())
	if err == nil || changed || cfg.Seq != 2 {
		t.Fatalf("offline Fetch = %+v, %v, %v", cfg, changed, err)
	}
}

func TestFetchRemoved(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	ctx := context.Background()
	if _, _, err := r.s.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.srv.Remove(r.id); err != nil {
		t.Fatal(err)
	}
	cfg, changed, err := r.s.Fetch(ctx)
	if !errors.Is(err, ErrRemoved) || changed || cfg.Seq != 1 {
		t.Fatalf("Fetch = %+v, %v, %v", cfg, changed, err)
	}
	// Fetch erases nothing.
	if _, ok, _ := LoadPairing(r.dir); !ok {
		t.Fatal("pairing erased")
	}
	r.stored(t)
	if _, err := devicekey.LoadOrCreate(r.dir); err != nil {
		t.Fatal(err)
	}
}

func TestFetchRemovalMustVerifyAndNameThisDevice(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	ctx := context.Background()
	var other atomic.Pointer[protocol.Envelope]
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusGone)
		_ = json.NewEncoder(w).Encode(other.Load())
	}))
	t.Cleanup(ts.Close)
	s := NewSyncer(client.New(ts.URL, r.key, r.id, r.clock.Now), r.dir)
	for name, env := range map[string]func() (protocol.Envelope, error){
		"unpinned key": func() (protocol.Envelope, error) {
			return protocol.SealRemoval(newTestKey(t), protocol.Removal{Removed: r.id})
		},
		"another device": func() (protocol.Envelope, error) {
			return protocol.SealRemoval(r.srvKey, protocol.Removal{Removed: "dev-other"})
		},
	} {
		e, err := env()
		if err != nil {
			t.Fatal(err)
		}
		other.Store(&e)
		if _, _, err := s.Fetch(ctx); err == nil || errors.Is(err, ErrRemoved) {
			t.Fatalf("%s: Fetch = %v, want a refusal that is not ErrRemoved", name, err)
		}
		if s.LastError() == "" {
			t.Fatalf("%s: no LastError", name)
		}
	}
}

func TestFetchUnknownDeviceIsTypedAndErasesNothing(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	ctx := context.Background()
	if _, _, err := r.s.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	ghost := NewSyncer(client.New(r.url, r.key, "dev-nobody", r.clock.Now), r.dir)
	if _, _, err := ghost.Fetch(ctx); !errors.Is(err, client.ErrUnknownDevice) {
		t.Fatalf("Fetch = %v, want ErrUnknownDevice", err)
	}
	if _, ok, _ := LoadPairing(r.dir); !ok {
		t.Fatal("pairing erased")
	}
	r.stored(t)
}

func TestFetchNotPaired(t *testing.T) {
	t.Parallel()
	d, _ := state.Open(t.TempDir())
	key := newTestKey(t)
	s := NewSyncer(client.New("http://127.0.0.1:1", key, "x", epochNow), d)
	if _, _, err := s.Fetch(context.Background()); !errors.Is(err, ErrNotPaired) {
		t.Fatalf("Fetch = %v, want ErrNotPaired", err)
	}
}

func TestReset(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	if _, _, err := r.s.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := r.dir.WriteFile("keep.txt", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := Reset(r.dir); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{PairingFile, ConfigFile, "device.key"} {
		if _, err := os.Stat(r.dir.Path(f)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: %v", f, err)
		}
	}
	if _, err := os.Stat(r.dir.Path("keep.txt")); err != nil {
		t.Fatal(err)
	}
	if err := Reset(r.dir); err != nil { // idempotent
		t.Fatal(err)
	}
}

func epochNow() time.Time { return epoch }

// writeStored puts a config signed by key into config.json as an earlier fetch would have.
func writeStored(t *testing.T, d *state.Dir, key ed25519.PrivateKey, cfg protocol.Config) {
	t.Helper()
	env, err := protocol.SealConfig(key, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.WriteJSON(ConfigFile, storedConfig{Envelope: env, ETag: `"old"`, Seq: cfg.Seq}); err != nil {
		t.Fatal(err)
	}
}

func TestStoredConfigOfAnotherPairingIsIgnored(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	ctx := context.Background()
	oldKey := newTestKey(t)
	writeStored(t, r.dir, oldKey, protocol.Config{
		DeviceID: "dev-old", Seq: 9, App: urlApp,
		ServerKeys: []string{protocol.EncodePublicKey(oldKey.Public().(ed25519.PublicKey))},
	})
	before, _, _ := LoadPairing(r.dir)
	if _, ok, err := LoadConfig(r.dir); ok || err != nil {
		t.Fatalf("LoadConfig = %v, %v, want not found", ok, err)
	}
	r.set(t, urlApp) // seq 2
	cfg, changed, err := r.s.Fetch(ctx)
	if err != nil || !changed || cfg.Seq != 2 || cfg.DeviceID != r.id {
		t.Fatalf("Fetch = %+v, %v, %v", cfg, changed, err)
	}
	after, _, _ := LoadPairing(r.dir)
	if len(after.ServerKeys) != 1 || after.ServerKeys[0] != before.ServerKeys[0] {
		t.Fatalf("pinned keys changed: %+v", after)
	}
	if got := r.stored(t); got.DeviceID != r.id || got.Seq != 2 {
		t.Fatalf("stored = %+v", got)
	}
	if r.s.LastError() != "" {
		t.Fatalf("LastError = %q", r.s.LastError())
	}
}

func TestCorruptStoredConfigDoesNotBlockFetch(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	if err := r.dir.WriteFile(ConfigFile, []byte("{not json")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadConfig(r.dir); err == nil {
		t.Fatal("LoadConfig accepted a corrupt file")
	}
	cfg, changed, err := r.s.Fetch(context.Background())
	if err != nil || !changed || cfg.Seq != 1 {
		t.Fatalf("Fetch = %+v, %v, %v", cfg, changed, err)
	}
	r.stored(t)
}

func TestFetchRefusesReplyWithoutETag(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		env, _ := protocol.SealConfig(r.srvKey, protocol.Config{DeviceID: r.id, Seq: 3, App: urlApp})
		_ = json.NewEncoder(w).Encode(env)
	}))
	t.Cleanup(ts.Close)
	s := NewSyncer(client.New(ts.URL, r.key, r.id, r.clock.Now), r.dir)
	if _, changed, err := s.Fetch(context.Background()); err == nil || changed || s.LastError() == "" {
		t.Fatalf("Fetch = %v, %v, LastError %q", changed, err, s.LastError())
	}
	if _, ok, _ := LoadConfig(r.dir); ok {
		t.Fatal("stored a config with no ETag")
	}
}

func TestNotModifiedKeepsLastError(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	ctx := context.Background()
	if _, _, err := r.s.Fetch(ctx); err != nil {
		t.Fatal(err)
	}
	r.forge(t, r.srvKey, protocol.Config{DeviceID: r.id, Seq: 1, App: urlApp}) // refused: seq not above
	if _, _, err := r.s.Fetch(ctx); err == nil {
		t.Fatal("want a refusal")
	}
	r.forged.Store(nil)
	if _, changed, err := r.s.Fetch(ctx); err != nil || changed { // the real server answers 304
		t.Fatalf("Fetch = %v, %v", changed, err)
	}
	if r.s.LastError() == "" {
		t.Fatal("a 304 cleared LastError")
	}
}
