// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestEnvelopeVector(t *testing.T) {
	t.Parallel()
	v := loadVectors(t)
	for _, e := range v.Envelopes {
		got, err := seal(purposePrefix(e.Purpose), v.key(t, e.Signer), json.RawMessage(e.PayloadJSON))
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
		if msg := hex.EncodeToString(envelopeMessage(purposePrefix(e.Purpose), []byte(e.PayloadJSON))); msg != e.MessageHex {
			t.Errorf("%s: signed message %s, want %s", e.Name, msg, e.MessageHex)
		}
		if err := open(purposePrefix(e.Purpose), got, []ed25519.PublicKey{pub}, &raw); err != nil || string(raw) != e.PayloadJSON {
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
	env, err := SealConfig(key, in)
	if err != nil {
		t.Fatal(err)
	}
	var out Config
	if err := OpenConfig(env, []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}, &out); err != nil {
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
	nonCanon := good
	nonCanon.Payload = good.Payload[:20] + "\n" + good.Payload[20:]
	crlfSig := good
	crlfSig.Sig = good.Sig[:20] + "\r\n" + good.Sig[20:]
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
		{"payload with a line break", nonCanon, trusted, ErrBadSignature},
		{"signature with a line break", crlfSig, trusted, ErrBadSignature},
		{"signed by another key but named as the trusted one", func() Envelope {
			e, _ := seal(configPrefix, v.key(t, "release"), json.RawMessage(`{"a":1}`))
			e.KeyID = good.KeyID
			return e
		}(), trusted, ErrBadSignature},
	}
	for _, c := range cases {
		var out Config
		if err := OpenConfig(c.env, c.keys, &out); !errors.Is(err, c.want) {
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
	if err := OpenConfig(env, keys, &out); err != nil || out.Seq != 7 {
		t.Fatalf("err %v seq %d", err, out.Seq)
	}
}

func TestOpenIgnoresUnknownFields(t *testing.T) {
	t.Parallel()
	v := loadVectors(t)
	key := v.key(t, "server")
	env, _ := seal(configPrefix, key, json.RawMessage(`{"device_id":"d","seq":1,"future":{"x":1}}`))
	var out Config
	if err := OpenConfig(env, []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}, &out); err != nil || out.DeviceID != "d" {
		t.Fatalf("err %v", err)
	}
}

func TestEnvelopePurposesAreSeparate(t *testing.T) {
	t.Parallel()
	v := loadVectors(t)
	skey := v.key(t, "server")
	spub := []ed25519.PublicKey{skey.Public().(ed25519.PublicKey)}
	cfg, err := SealConfig(skey, Config{DeviceID: "dev_01", Seq: 1, App: App{Kind: AppNone}})
	if err != nil {
		t.Fatal(err)
	}
	rel, err := SealRelease(skey, Release{Version: "0.1.1", Platform: "linux-amd64"})
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	var r Release
	if err := OpenRelease(cfg, spub, &r); !errors.Is(err, ErrBadSignature) {
		t.Errorf("config opened as a release: %v", err)
	}
	if err := OpenConfig(rel, spub, &c); !errors.Is(err, ErrBadSignature) {
		t.Errorf("release opened as a config: %v", err)
	}
	if err := OpenRelease(rel, spub, &r); err != nil || r.Version != "0.1.1" {
		t.Errorf("release: %v", err)
	}
	cmds, err := SealCommands(skey, HeartbeatReply{DeviceID: "dev_01", TS: 5, Commands: []Command{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := OpenConfig(cmds, spub, &c); !errors.Is(err, ErrBadSignature) {
		t.Errorf("heartbeat reply opened as a config: %v", err)
	}
	if err := OpenRelease(cmds, spub, &r); !errors.Is(err, ErrBadSignature) {
		t.Errorf("heartbeat reply opened as a release: %v", err)
	}
	for name, env := range map[string]Envelope{"config": cfg, "release": rel} {
		if _, err := OpenCommands(env, spub, "dev_01", 5); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s opened as a heartbeat reply: %v", name, err)
		}
	}
	if _, err := OpenRemoval(cmds, spub); !errors.Is(err, ErrBadSignature) {
		t.Errorf("heartbeat reply opened as a removal: %v", err)
	}
}

func TestOpenCommands(t *testing.T) {
	t.Parallel()
	v := loadVectors(t)
	key := v.key(t, "server")
	pub := []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}
	in := HeartbeatReply{DeviceID: "dev_01", TS: 1780000000, ConfigETag: `"e7"`,
		Commands: []Command{{ID: "c1", Action: ActionVolume, Args: json.RawMessage(`{"level":30}`)}}}
	env, err := SealCommands(key, in)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenCommands(env, pub, "dev_01", 1780000000)
	if err != nil || got.ConfigETag != `"e7"` || len(got.Commands) != 1 || got.Commands[0].ID != "c1" {
		t.Fatalf("round trip: %+v %v", got, err)
	}

	forged, _ := SealCommands(v.key(t, "release"), in) // a key the device does not pin
	named := forged
	named.KeyID = env.KeyID // and one that claims to be the pinned key
	for _, c := range []struct {
		name string
		env  Envelope
		id   string
		ts   int64
		want error
	}{
		{"forged by an unpinned key", forged, "dev_01", 1780000000, ErrUnknownKey},
		{"forged, naming the pinned key", named, "dev_01", 1780000000, ErrBadSignature},
		{"for another device", env, "dev_02", 1780000000, ErrNotThisRequest},
		{"replayed to another heartbeat", env, "dev_01", 1780000060, ErrNotThisRequest},
	} {
		got, err := OpenCommands(c.env, pub, c.id, c.ts)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: err %v, want %v", c.name, err, c.want)
		}
		if got.Commands != nil || got.ConfigETag != "" {
			t.Errorf("%s: returned a reply despite the failure", c.name)
		}
	}
}

func TestRemoval(t *testing.T) {
	t.Parallel()
	v := loadVectors(t)
	key := v.key(t, "server")
	pub := []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}
	env, err := SealRemoval(key, Removal{Removed: "dev_01"})
	if err != nil {
		t.Fatal(err)
	}
	if id, err := OpenRemoval(env, pub); err != nil || id != "dev_01" {
		t.Fatalf("id %q err %v", id, err)
	}
	if _, err := OpenRemoval(env, []ed25519.PublicKey{v.key(t, "release").Public().(ed25519.PublicKey)}); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("untrusted key: %v", err)
	}
	cfg, _ := SealConfig(key, Config{DeviceID: "dev_01", Seq: 1, App: App{Kind: AppNone}})
	if _, err := OpenRemoval(cfg, pub); err == nil {
		t.Error("a config was accepted as a removal")
	}
	bad, _ := SealRemoval(key, Removal{Removed: "a b"})
	if _, err := OpenRemoval(bad, pub); err == nil {
		t.Error("removal of an invalid id accepted")
	}
	var c Config
	if err := OpenConfig(env, pub, &c); err != nil || c.Validate() == nil {
		t.Errorf("a removal validated as a config: %v", err)
	}
}
