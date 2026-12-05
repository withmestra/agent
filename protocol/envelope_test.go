// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestEnvelopeVector(t *testing.T) {
	t.Parallel()
	v := loadVectors(t)
	for _, e := range v.Envelopes {
		got, err := Seal(v.key(t, e.Signer), json.RawMessage(e.PayloadJSON))
		if err != nil {
			t.Fatal(err)
		}
		if e.Envelope == nil || got != *e.Envelope {
			t.Errorf("%s: envelope\n got %+v\nwant %+v", e.Name, got, e.Envelope)
		}
		if got.KeyID != v.Keys[e.Signer].KeyID {
			t.Errorf("%s: key id %q", e.Name, got.KeyID)
		}
		var raw json.RawMessage
		pub := v.key(t, e.Signer).Public().(ed25519.PublicKey)
		if err := Open(got, []ed25519.PublicKey{pub}, &raw); err != nil || string(raw) != e.PayloadJSON {
			t.Errorf("%s: open: %v %s", e.Name, err, raw)
		}
	}
}

func TestSealOpenConfig(t *testing.T) {
	t.Parallel()
	v := loadVectors(t)
	key := v.key(t, "server")
	vol := 40
	in := Config{DeviceID: "dev_01", Seq: 3, App: App{Kind: AppNone}, Settings: Settings{Volume: &vol}}
	env, err := Seal(key, in)
	if err != nil {
		t.Fatal(err)
	}
	var out Config
	if err := Open(env, []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}, &out); err != nil {
		t.Fatal(err)
	}
	if out.DeviceID != "dev_01" || out.Seq != 3 || *out.Settings.Volume != 40 {
		t.Errorf("round trip: %+v", out)
	}
}

func TestOpenRejects(t *testing.T) {
	t.Parallel()
	v := loadVectors(t)
	good := *v.Envelopes[0].Envelope
	pub := v.key(t, "server").Public().(ed25519.PublicKey)
	other := v.key(t, "release").Public().(ed25519.PublicKey)
	trusted := []ed25519.PublicKey{pub}

	edited := good
	edited.Payload = Encode([]byte(strings.Replace(v.Envelopes[0].PayloadJSON, `"seq":7`, `"seq":8`, 1)))
	badSig := good
	badSig.Sig = Encode(make([]byte, ed25519.SignatureSize))
	unknown := good
	unknown.KeyID = KeyID(other)
	padded := good
	padded.Payload += "="
	shortSig := good
	shortSig.Sig = good.Sig[:10]
	cases := []struct {
		name string
		env  Envelope
		keys []ed25519.PublicKey
		want error
	}{
		{"unknown key id", unknown, trusted, ErrUnknownKey},
		{"no keys", good, nil, ErrUnknownKey},
		{"key id of an untrusted key", good, []ed25519.PublicKey{other}, ErrUnknownKey},
		{"bad signature", badSig, trusted, ErrBadSignature},
		{"short signature", shortSig, trusted, ErrBadSignature},
		{"payload edited", edited, trusted, ErrBadSignature},
		{"padded payload", padded, trusted, ErrBadSignature},
		{"signed by another key but named as the trusted one", func() Envelope {
			e, _ := Seal(v.key(t, "release"), json.RawMessage(`{"a":1}`))
			e.KeyID = good.KeyID
			return e
		}(), trusted, ErrBadSignature},
	}
	for _, c := range cases {
		var out Config
		if err := Open(c.env, c.keys, &out); !errors.Is(err, c.want) {
			t.Errorf("%s: err %v, want %v", c.name, err, c.want)
		}
		if out.Seq != 0 {
			t.Errorf("%s: decoded into out despite the failure", c.name)
		}
	}
}

func TestOpenAcceptsAnyTrustedKey(t *testing.T) {
	t.Parallel()
	v := loadVectors(t)
	env := *v.Envelopes[0].Envelope
	keys := []ed25519.PublicKey{v.key(t, "release").Public().(ed25519.PublicKey), v.key(t, "server").Public().(ed25519.PublicKey)}
	var out Config
	if err := Open(env, keys, &out); err != nil || out.Seq != 7 {
		t.Fatalf("err %v seq %d", err, out.Seq)
	}
}

func TestOpenIgnoresUnknownFields(t *testing.T) {
	t.Parallel()
	v := loadVectors(t)
	key := v.key(t, "server")
	env, _ := Seal(key, json.RawMessage(`{"device_id":"d","seq":1,"future":{"x":1}}`))
	var out Config
	if err := Open(env, []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}, &out); err != nil || out.DeviceID != "d" {
		t.Fatalf("err %v", err)
	}
}
