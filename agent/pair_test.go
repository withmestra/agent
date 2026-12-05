// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"withmestra.com/agent/client"
	"withmestra.com/agent/fakeserver"
	"withmestra.com/agent/protocol"
	"withmestra.com/agent/state"
)

var epoch = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type rig struct {
	srv   *fakeserver.Server
	ts    *httptest.Server
	clock *fakeClock
	down  atomic.Bool // when set, every request is answered 503
	dir   *state.Dir
	c     *client.Client
	codes []string
	waits []time.Duration
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{clock: &fakeClock{t: epoch}}
	r.srv = fakeserver.New(fakeserver.Options{Now: r.clock.Now})
	r.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if r.down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		r.srv.ServeHTTP(w, req)
	}))
	t.Cleanup(r.ts.Close)
	d, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r.dir = d
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	r.c = client.New(r.ts.URL, key, "", r.clock.Now)
	return r
}

func (r *rig) show(code string) { r.codes = append(r.codes, code) }

// sleeper returns a Sleeper that records waits and runs hook(n) with the number of sleeps so far (from 1).
func (r *rig) sleeper(hook func(n int) error) Sleeper {
	return func(ctx context.Context, d time.Duration) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		r.waits = append(r.waits, d)
		if hook != nil {
			return hook(len(r.waits))
		}
		return nil
	}
}

func (r *rig) lastCode() string { return r.codes[len(r.codes)-1] }

func TestPairHappyPath(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	sleep := r.sleeper(func(n int) error {
		_, err := r.srv.Claim(r.lastCode())
		return err
	})
	if err := Pair(context.Background(), r.c, r.show, r.dir, sleep); err != nil {
		t.Fatal(err)
	}
	if len(r.codes) != 1 || len(r.codes[0]) != 6 {
		t.Fatalf("codes shown = %v", r.codes)
	}
	if !slices.Equal(r.waits, []time.Duration{5 * time.Second}) {
		t.Fatalf("waits = %v, want one poll interval", r.waits)
	}
	p, ok, err := LoadPairing(r.dir)
	if err != nil || !ok {
		t.Fatalf("LoadPairing = %v, %v", ok, err)
	}
	if p.ServerURL != r.ts.URL || p.DeviceID == "" || len(p.ServerKeys) != 1 {
		t.Fatalf("pairing = %+v", p)
	}
	if want := protocol.EncodePublicKey(r.srv.ServerPublicKeys()[0]); p.ServerKeys[0] != want {
		t.Fatalf("pinned key = %s, want %s", p.ServerKeys[0], want)
	}
}

func TestPairUnclaimedPollsAgain(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	sleep := r.sleeper(func(n int) error {
		if n == 3 {
			_, err := r.srv.Claim(r.lastCode())
			return err
		}
		return nil
	})
	if err := Pair(context.Background(), r.c, r.show, r.dir, sleep); err != nil {
		t.Fatal(err)
	}
	if len(r.waits) != 3 || len(r.codes) != 1 {
		t.Fatalf("waits = %v, codes = %v", r.waits, r.codes)
	}
}

func TestPairExpiredCodeRestartsWithNewCode(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	sleep := r.sleeper(func(n int) error {
		if n == 1 {
			r.clock.Add(fakeserver.PairCodeTTL) // the first code runs out
			return nil
		}
		_, err := r.srv.Claim(r.lastCode())
		return err
	})
	if err := Pair(context.Background(), r.c, r.show, r.dir, sleep); err != nil {
		t.Fatal(err)
	}
	if len(r.codes) != 2 {
		t.Fatalf("codes = %v, want a second code after expiry", r.codes)
	}
	if _, ok, _ := LoadPairing(r.dir); !ok {
		t.Fatal("not paired")
	}
}

func TestPairServerDownThenUp(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.down.Store(true)
	const failures = 8
	sleep := r.sleeper(func(n int) error {
		switch {
		case n == failures:
			r.down.Store(false) // back before the next attempt
		case n > failures:
			_, err := r.srv.Claim(r.lastCode())
			return err
		}
		return nil
	})
	if err := Pair(context.Background(), r.c, r.show, r.dir, sleep); err != nil {
		t.Fatal(err)
	}
	want := []time.Duration{1, 2, 4, 8, 16, 32, 60, 60, 5}
	for i := range want {
		want[i] *= time.Second
	}
	if !slices.Equal(r.waits, want) {
		t.Fatalf("waits = %v, want %v (doubling to a 60s cap, then the poll interval)", r.waits, want)
	}
	if len(r.codes) != 1 {
		t.Fatalf("codes = %v", r.codes)
	}
}

func TestPairServerDownWhilePolling(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	sleep := r.sleeper(func(n int) error {
		switch n {
		case 1:
			r.down.Store(true) // the poll after this sleep fails
		case 3:
			r.down.Store(false)
		case 4:
			_, err := r.srv.Claim(r.lastCode())
			return err
		}
		return nil
	})
	if err := Pair(context.Background(), r.c, r.show, r.dir, sleep); err != nil {
		t.Fatal(err)
	}
	want := []time.Duration{5 * time.Second, time.Second, 5 * time.Second, 5 * time.Second}
	if !slices.Equal(r.waits, want) {
		t.Fatalf("waits = %v, want %v", r.waits, want)
	}
	if len(r.codes) != 1 {
		t.Fatalf("a poll failure must not start a new pairing; codes = %v", r.codes)
	}
}

func TestPairStopsWhenContextEnds(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	sleep := r.sleeper(func(n int) error {
		cancel()
		return ctx.Err()
	})
	err := Pair(ctx, r.c, r.show, r.dir, sleep)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if _, ok, _ := LoadPairing(r.dir); ok {
		t.Fatal("pairing.json written without a claim")
	}
}

func TestPairRefusedRequestIsAnError(t *testing.T) {
	t.Parallel()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"bad_request"}`))
	}))
	defer ts.Close()
	d, _ := state.Open(t.TempDir())
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	var sleeps int
	err := Pair(context.Background(), client.New(ts.URL, key, "", time.Now), func(string) {}, d,
		func(context.Context, time.Duration) error { sleeps++; return nil })
	var se *client.StatusError
	if !errors.As(err, &se) || se.Status != 400 || sleeps != 0 {
		t.Fatalf("err = %v, sleeps = %d; want an immediate 400", err, sleeps)
	}
}

func TestPairRefusesABadClaim(t *testing.T) {
	t.Parallel()
	keyN := func(i byte) string {
		return protocol.EncodePublicKey(ed25519.NewKeyFromSeed(slices.Repeat([]byte{i}, 32)).Public().(ed25519.PublicKey))
	}
	good := keyN(1)
	list := func(n int) string {
		var ks []string
		for i := 0; i < n; i++ {
			ks = append(ks, `"`+keyN(byte(i+1))+`"`)
		}
		return strings.Join(ks, ",")
	}
	for name, body := range map[string]string{
		"no keys":        `{"device_id":"dev-1","server_keys":[]}`,
		"missing keys":   `{"device_id":"dev-1"}`,
		"bad key":        `{"device_id":"dev-1","server_keys":["not a key"]}`,
		"too many":       `{"device_id":"dev-1","server_keys":[` + list(9) + `]}`,
		"duplicate keys": `{"device_id":"dev-1","server_keys":["` + good + `","` + good + `"]}`,
		"bad id":         `{"device_id":"dev 1","server_keys":["` + good + `"]}`,
		"empty id":       `{"device_id":"","server_keys":["` + good + `"]}`,
		"long id":        `{"device_id":"` + strings.Repeat("a", 129) + `","server_keys":["` + good + `"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method == "POST" {
					w.WriteHeader(201)
					_, _ = w.Write([]byte(`{"pair_id":"p","code":"111111","poll_after_s":5}`))
					return
				}
				_, _ = w.Write([]byte(body))
			}))
			defer ts.Close()
			d, _ := state.Open(t.TempDir())
			_, key, _ := ed25519.GenerateKey(rand.Reader)
			// The bad claim is dropped and pairing starts over with a new code, after a wait that grows; the
			// test stops it after three bad answers.
			var waits []time.Duration
			shown := 0
			stop := errors.New("stop")
			err := Pair(context.Background(), client.New(ts.URL, key, "", time.Now), func(string) { shown++ }, d,
				func(_ context.Context, w time.Duration) error {
					waits = append(waits, w)
					if shown > 3 {
						return stop
					}
					return nil
				})
			if !errors.Is(err, stop) {
				t.Fatalf("Pair = %v, want it to keep going until stopped", err)
			}
			if _, ok, _ := LoadPairing(d); ok {
				t.Fatal("pairing.json was written")
			}
			// Waits: poll, back off 1 s, poll, back off 2 s, poll, back off 4 s, poll.
			var backoffs []time.Duration
			for _, w := range waits {
				if w != 5*time.Second {
					backoffs = append(backoffs, w)
				}
			}
			if !slices.Equal(backoffs, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}) {
				t.Fatalf("waits %v", waits)
			}
		})
	}
}

func TestPairNewKeepsAnExistingPairing(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	if err := r.dir.WriteJSON(PairingFile, Pairing{ServerURL: "https://x", DeviceID: "dev-1", ServerKeys: []string{"k"}}); err != nil {
		t.Fatal(err)
	}
	err := PairNew(context.Background(), r.ts.URL, r.show, r.dir, r.sleeper(nil), r.clock.Now)
	if err == nil {
		t.Fatal("paired again over an existing pairing")
	}
	p, _, _ := LoadPairing(r.dir)
	if p.DeviceID != "dev-1" {
		t.Fatalf("pairing changed: %+v", p)
	}
	if len(r.codes) != 0 {
		t.Fatal("pairing was started")
	}
}

func TestPairNewRefusesPlainHTTPToARemoteHost(t *testing.T) {
	t.Parallel()
	d, _ := state.Open(t.TempDir())
	err := PairNew(context.Background(), "http://agent.example.com", func(string) {}, d, RealSleep, time.Now)
	if err == nil {
		t.Fatal("http to a remote host was accepted")
	}
	if _, err := os.Stat(d.Path("device.key")); err == nil {
		t.Fatal("a key was created before the URL was checked")
	}
}

func TestPairAcceptsEightDistinctKeys(t *testing.T) {
	t.Parallel()
	var ks []string
	for i := 0; i < 8; i++ {
		ks = append(ks, `"`+protocol.EncodePublicKey(ed25519.NewKeyFromSeed(slices.Repeat([]byte{byte(i + 1)}, 32)).Public().(ed25519.PublicKey))+`"`)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == "POST" {
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"pair_id":"p","code":"111111","poll_after_s":5}`))
			return
		}
		_, _ = w.Write([]byte(`{"device_id":"dev-1","server_keys":[` + strings.Join(ks, ",") + `]}`))
	}))
	defer ts.Close()
	d, _ := state.Open(t.TempDir())
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	if err := Pair(context.Background(), client.New(ts.URL, key, "", time.Now), func(string) {}, d,
		func(context.Context, time.Duration) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestPairRemovesAnOldConfig(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	if err := r.dir.WriteJSON(ConfigFile, map[string]string{"old": "config"}); err != nil {
		t.Fatal(err)
	}
	sleep := r.sleeper(func(int) error { _, err := r.srv.Claim(r.lastCode()); return err })
	if err := Pair(context.Background(), r.c, r.show, r.dir, sleep); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(r.dir.Path(ConfigFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("config.json survived the new pairing: %v", err)
	}
}

func TestPairResumesAcrossARestart(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	// First run: shows a code, then the process "stops" during the first wait.
	err := Pair(ctx, r.c, r.show, r.dir, r.sleeper(func(int) error { cancel(); return ctx.Err() }))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("first run = %v", err)
	}
	if _, err := os.Stat(r.dir.Path(PendingFile)); err != nil {
		t.Fatalf("pending pairing not saved: %v", err)
	}
	// Second run: the same code, no new POST /pair.
	sleep := r.sleeper(func(n int) error { _, err := r.srv.Claim(r.lastCode()); return err })
	if err := Pair(context.Background(), r.c, r.show, r.dir, sleep); err != nil {
		t.Fatal(err)
	}
	if len(r.codes) != 2 || r.codes[0] != r.codes[1] {
		t.Fatalf("codes = %v, want the same code twice", r.codes)
	}
	if _, err := os.Stat(r.dir.Path(PendingFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pending file kept after pairing: %v", err)
	}
	if _, ok, _ := LoadPairing(r.dir); !ok {
		t.Fatal("not paired")
	}
}

func TestPairDropsAnExpiredPendingPairing(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	_ = Pair(ctx, r.c, r.show, r.dir, r.sleeper(func(int) error { cancel(); return ctx.Err() }))
	r.clock.Add(fakeserver.PairCodeTTL) // the saved code is dead now
	sleep := r.sleeper(func(int) error {
		if len(r.codes) < 3 {
			return nil // the saved code is shown, polled and found expired
		}
		_, err := r.srv.Claim(r.lastCode())
		return err
	})
	if err := Pair(context.Background(), r.c, r.show, r.dir, sleep); err != nil {
		t.Fatal(err)
	}
	if len(r.codes) != 3 {
		t.Fatalf("codes = %v", r.codes)
	}
	if _, ok, _ := LoadPairing(r.dir); !ok {
		t.Fatal("not paired")
	}
}

func TestPairPendingForAnotherServerIsIgnored(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	if err := r.dir.WriteJSON(PendingFile, pending{"https://other.example.com", protocol.EncodePublicKey(r.c.PublicKey()), "p1", "999999", 5}); err != nil {
		t.Fatal(err)
	}
	sleep := r.sleeper(func(int) error { _, err := r.srv.Claim(r.lastCode()); return err })
	if err := Pair(context.Background(), r.c, r.show, r.dir, sleep); err != nil {
		t.Fatal(err)
	}
	if r.codes[0] == "999999" {
		t.Fatal("resumed a pairing for another server")
	}
}

func TestPairWrongServerAddressIsPermanent(t *testing.T) {
	t.Parallel()
	ts := httptest.NewServer(http.NotFoundHandler())
	defer ts.Close()
	d, _ := state.Open(t.TempDir())
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	var sleeps int
	err := Pair(context.Background(), client.New(ts.URL, key, "", time.Now), func(string) {}, d,
		func(context.Context, time.Duration) error { sleeps++; return nil })
	if !errors.Is(err, client.ErrNotFound) || sleeps != 0 {
		t.Fatalf("err = %v, sleeps = %d; want an immediate not-found error", err, sleeps)
	}
}

func TestPairIgnoresAPendingPairingFromAnotherKey(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	// A reset that stopped after the key was erased but before the pending file was: the next pair makes a
	// new key and must not resume the old pair id.
	_, oldKey, _ := ed25519.GenerateKey(rand.Reader)
	old := pending{r.ts.URL, protocol.EncodePublicKey(oldKey.Public().(ed25519.PublicKey)), "oldpair", "999999", 5}
	if err := r.dir.WriteJSON(PendingFile, old); err != nil {
		t.Fatal(err)
	}
	sleep := r.sleeper(func(int) error { _, err := r.srv.Claim(r.lastCode()); return err })
	if err := Pair(context.Background(), r.c, r.show, r.dir, sleep); err != nil {
		t.Fatal(err)
	}
	if len(r.codes) != 1 || r.codes[0] == "999999" {
		t.Fatalf("codes = %v, want one fresh code", r.codes)
	}
	if _, ok, _ := LoadPairing(r.dir); !ok {
		t.Fatal("not paired")
	}
}

func TestResetRemovesThePendingPairingBeforeTheKey(t *testing.T) {
	t.Parallel()
	d, _ := state.Open(t.TempDir())
	for _, f := range []string{PendingFile, PairingFile, ConfigFile, "device.key"} {
		if err := d.WriteFile(f, []byte("{}")); err != nil {
			t.Fatal(err)
		}
	}
	if err := Reset(d); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{PendingFile, PairingFile, ConfigFile, "device.key"} {
		if _, err := os.Stat(d.Path(f)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s survived reset", f)
		}
	}
	// Order: if removing the key fails, the pending file is already gone. Make the key a non-empty
	// directory so its removal fails.
	d2, _ := state.Open(t.TempDir())
	_ = d2.WriteFile(PendingFile, []byte("{}"))
	if err := os.MkdirAll(d2.Path("device.key", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Reset(d2); err == nil {
		t.Fatal("expected the key removal to fail")
	}
	if _, err := os.Stat(d2.Path(PendingFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the pending pairing outlived a failed reset of the key")
	}
}
