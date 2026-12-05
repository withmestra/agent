// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors.json from its inputs")

type vectorKey struct {
	Seed   string `json:"seed"`
	Public string `json:"public,omitempty"`
	KeyID  string `json:"key_id,omitempty"`
}

type vectorRequest struct {
	Name      string `json:"name"`
	ID        string `json:"id"`
	TS        int64  `json:"ts"`
	Method    string `json:"method"`
	PathQuery string `json:"path_query"`
	Body      string `json:"body"`
	Header    string `json:"header,omitempty"`
	// MessageHex is the exact byte string the device key signs, as hex.
	MessageHex string `json:"message_hex,omitempty"`
}

type vectorEnvelope struct {
	Name        string    `json:"name"`
	Signer      string    `json:"signer"`
	Purpose     string    `json:"purpose"` // config (also removals), release or commands (heartbeat replies)
	PayloadJSON string    `json:"payload_json"`
	Envelope    *Envelope `json:"envelope,omitempty"`
	// MessageHex is the exact byte string the signer signs, as hex.
	MessageHex string `json:"message_hex,omitempty"`
}

type vectorFile struct {
	Keys      map[string]*vectorKey `json:"keys"`
	Requests  []vectorRequest       `json:"requests"`
	Envelopes []vectorEnvelope      `json:"envelopes"`
}

const vectorsPath = "testdata/vectors.json"

var (
	vectorsOnce sync.Once
	vectors     vectorFile
	vectorsErr  error
)

func purposePrefix(p string) string {
	switch p {
	case "release":
		return releasePrefix
	case "commands":
		return commandsPrefix
	}
	return configPrefix
}

func (v *vectorFile) key(t testing.TB, name string) ed25519.PrivateKey {
	t.Helper()
	seed, err := hex.DecodeString(v.Keys[name].Seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("key %s: bad seed", name)
	}
	return ed25519.NewKeyFromSeed(seed)
}

// loadVectors reads the checked-in vectors. With -update it first rewrites every expected value from the
// inputs (seeds, requests, payloads); without it nothing is regenerated.
func loadVectors(t testing.TB) *vectorFile {
	t.Helper()
	vectorsOnce.Do(func() {
		b, err := os.ReadFile(vectorsPath)
		if err != nil {
			vectorsErr = err
			return
		}
		if vectorsErr = json.Unmarshal(b, &vectors); vectorsErr != nil {
			return
		}
		if !*update {
			return
		}
		for name, k := range vectors.Keys {
			priv := vectors.key(t, name)
			pub := priv.Public().(ed25519.PublicKey)
			k.Public, k.KeyID = EncodePublicKey(pub), KeyID(pub)
		}
		for i, r := range vectors.Requests {
			vectors.Requests[i].Header = SignRequest(vectors.key(t, "device"), r.ID, r.TS, r.Method, r.PathQuery, []byte(r.Body))
			vectors.Requests[i].MessageHex = hex.EncodeToString(requestMessage(r.TS, r.Method, r.PathQuery, []byte(r.Body)))
		}
		for i, e := range vectors.Envelopes {
			env, err := seal(purposePrefix(e.Purpose), vectors.key(t, e.Signer), json.RawMessage(e.PayloadJSON))
			vectors.Envelopes[i].MessageHex = hex.EncodeToString(envelopeMessage(purposePrefix(e.Purpose), []byte(e.PayloadJSON)))
			if err != nil {
				vectorsErr = err
				return
			}
			vectors.Envelopes[i].Envelope = &env
		}
		out, _ := json.MarshalIndent(&vectors, "", "  ")
		vectorsErr = os.WriteFile(vectorsPath, append(out, '\n'), 0o644)
	})
	if vectorsErr != nil {
		t.Fatal(vectorsErr)
	}
	return &vectors
}

func TestSignRequestVector(t *testing.T) {
	t.Parallel()
	v := loadVectors(t)
	for _, r := range v.Requests {
		got := SignRequest(v.key(t, "device"), r.ID, r.TS, r.Method, r.PathQuery, []byte(r.Body))
		msg := hex.EncodeToString(requestMessage(r.TS, r.Method, r.PathQuery, []byte(r.Body)))
		if msg != r.MessageHex || !strings.HasPrefix(string(requestMessage(r.TS, r.Method, r.PathQuery, nil)), "mestra-agent-v1\n"+r.Method+"\n") {
			t.Errorf("%s: signed message %s, want %s", r.Name, msg, r.MessageHex)
		}
		if r.Header == "" || got != r.Header {
			t.Errorf("%s: header\n got %q\nwant %q", r.Name, got, r.Header)
		}
		if !strings.HasPrefix(got, "v1 id="+r.ID+" ts=") {
			t.Errorf("%s: header shape %q", r.Name, got)
		}
	}
	for name, k := range v.Keys {
		pub := v.key(t, name).Public().(ed25519.PublicKey)
		if EncodePublicKey(pub) != k.Public || KeyID(pub) != k.KeyID || len(k.KeyID) != 32 {
			t.Errorf("key %s: public %q key_id %q", name, EncodePublicKey(pub), KeyID(pub))
		}
	}
}

func TestVerifyRequestAccepts(t *testing.T) {
	t.Parallel()
	v := loadVectors(t)
	pub := v.key(t, "device").Public().(ed25519.PublicKey)
	for _, r := range v.Requests {
		id, err := VerifyRequest(r.Header, pub, r.Method, r.PathQuery, []byte(r.Body), time.Unix(r.TS, 0))
		if err != nil || id != r.ID {
			t.Errorf("%s: id %q err %v", r.Name, id, err)
		}
		if hid, err := HeaderID(r.Header); err != nil || hid != r.ID {
			t.Errorf("%s: HeaderID %q %v", r.Name, hid, err)
		}
	}
}

func TestVerifyRequestWindowIsInclusive(t *testing.T) {
	t.Parallel()
	v := loadVectors(t)
	r := v.Requests[0]
	pub := v.key(t, "device").Public().(ed25519.PublicKey)
	ts := time.Unix(r.TS, 0)
	for _, tc := range []struct {
		skew time.Duration
		ok   bool
	}{{-300 * time.Second, true}, {300 * time.Second, true}, {-301 * time.Second, false}, {301 * time.Second, false}} {
		_, err := VerifyRequest(r.Header, pub, r.Method, r.PathQuery, []byte(r.Body), ts.Add(tc.skew))
		if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, ErrClock)) {
			t.Errorf("skew %s: err %v", tc.skew, err)
		}
	}
}

func TestVerifyRequestRejects(t *testing.T) {
	t.Parallel()
	v := loadVectors(t)
	r := v.Requests[0]
	pub := v.key(t, "device").Public().(ed25519.PublicKey)
	other := v.key(t, "server").Public().(ed25519.PublicKey)
	now := time.Unix(r.TS, 0)
	body := []byte(r.Body)
	// A request signed for a different second, to make a validly signed but stale header.
	stale := SignRequest(v.key(t, "device"), r.ID, r.TS-1000, r.Method, r.PathQuery, body)

	cases := []struct {
		name   string
		header string
		pub    ed25519.PublicKey
		method string
		path   string
		body   []byte
		now    time.Time
		want   error
	}{
		{"tampered body", r.Header, pub, r.Method, r.PathQuery, []byte(r.Body + " "), now, ErrBadSignature},
		{"tampered path", r.Header, pub, r.Method, r.PathQuery + "?a=1", body, now, ErrBadSignature},
		{"tampered method", r.Header, pub, "PUT", r.PathQuery, body, now, ErrBadSignature},
		{"wrong key", r.Header, other, r.Method, r.PathQuery, body, now, ErrBadSignature},
		{"empty key", r.Header, nil, r.Method, r.PathQuery, body, now, ErrBadSignature},
		{"clock ahead", stale, pub, r.Method, r.PathQuery, body, now, ErrClock},
		{"clock behind", r.Header, pub, r.Method, r.PathQuery, body, now.Add(-time.Hour), ErrClock},
		{"empty header", "", pub, r.Method, r.PathQuery, body, now, ErrBadSignature},
		{"wrong version", strings.Replace(r.Header, "v1 ", "v2 ", 1), pub, r.Method, r.PathQuery, body, now, ErrBadSignature},
		{"extra field", r.Header + " x=1", pub, r.Method, r.PathQuery, body, now, ErrBadSignature},
		{"padded signature", r.Header + "=", pub, r.Method, r.PathQuery, body, now, ErrBadSignature},
		{"signed ts edited", strings.Replace(r.Header, "ts=1780000000", "ts=1780000001", 1), pub, r.Method, r.PathQuery, body, now, ErrBadSignature},
		{"id edited to bad chars", strings.Replace(r.Header, "id=dev_01", "id=dev/01", 1), pub, r.Method, r.PathQuery, body, now, ErrBadSignature},
		{"non-canonical ts", strings.Replace(r.Header, "ts=1780000000", "ts=01780000000", 1), pub, r.Method, r.PathQuery, body, now, ErrBadSignature},
	}
	for _, c := range cases {
		_, err := VerifyRequest(c.header, c.pub, c.method, c.path, c.body, c.now)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: err %v, want %v", c.name, err, c.want)
		}
	}
}

func TestDecodeRefusesNonCanonical(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"AAAA\nAAAA", "AAAA\r\nAAAA", "AAAA=", "AB", "AA\n", "A", "+/+/", "AAAA ", "AAAAA"} {
		if b, err := Decode(bad); err == nil {
			t.Errorf("Decode(%q) = %x, accepted", bad, b)
		}
	}
	if b, err := Decode(""); err != nil || len(b) != 0 {
		t.Errorf("empty: %v", err)
	}
	if b, err := Decode("AAAA"); err != nil || len(b) != 3 {
		t.Errorf("AAAA: %v", err)
	}
}

func TestParsePublicKey(t *testing.T) {
	t.Parallel()
	v := loadVectors(t)
	pub := v.key(t, "server").Public().(ed25519.PublicKey)
	got, err := ParsePublicKey(EncodePublicKey(pub))
	if err != nil || !pub.Equal(got) {
		t.Fatalf("round trip: %v", err)
	}
	enc := EncodePublicKey(pub)
	for _, bad := range []string{"", "AAAA", enc + "=", enc[:20] + "\n" + enc[20:], enc[:20] + "\r\n" + enc[20:], " " + enc, enc + "\n", strings.ToUpper(EncodePublicKey(pub)) + "!"} {
		if _, err := ParsePublicKey(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
