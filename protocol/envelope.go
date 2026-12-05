// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
)

// ErrNotThisRequest: a heartbeat reply verified, but it names another device or answers another request.
var ErrNotThisRequest = errors.New("protocol: the reply answers another device or request")

// Envelope is a signed message the device acts on: a config, removal or heartbeat reply, signed by a server key,
// or a release, signed by a release key. Payload is the base64url of the JSON bytes that were signed; KeyID names the signing
// key (see KeyID); Sig is the base64url Ed25519 signature. Each purpose signs under its own prefix, so an
// envelope made for one purpose never verifies as another.
type Envelope struct {
	Payload string `json:"payload"`
	KeyID   string `json:"key_id"`
	Sig     string `json:"sig"`
}

// Removal is the payload of the signed answer to GET /config that tells a device it has been removed.
type Removal struct {
	Removed string `json:"removed"`
}

// Validate checks that the removal names a well-formed device id.
func (r Removal) Validate() error {
	if !ValidID(r.Removed) {
		return fmt.Errorf("removed: not a valid id")
	}
	return nil
}

func envelopeMessage(prefix string, payload []byte) []byte { return append([]byte(prefix), payload...) }

func seal(prefix string, key ed25519.PrivateKey, payload any) (Envelope, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return Envelope{}, err
	}
	if len(b) > MaxEnvelopePayload {
		return Envelope{}, fmt.Errorf("protocol: payload larger than %d bytes", MaxEnvelopePayload)
	}
	return Envelope{
		Payload: Encode(b),
		KeyID:   KeyID(key.Public().(ed25519.PublicKey)),
		Sig:     Encode(ed25519.Sign(key, envelopeMessage(prefix, b))),
	}, nil
}

func open(prefix string, env Envelope, keys []ed25519.PublicKey, out any) error {
	var pub ed25519.PublicKey
	for _, k := range keys {
		if len(k) == ed25519.PublicKeySize && KeyID(k) == env.KeyID {
			pub = k
			break
		}
	}
	if pub == nil {
		return fmt.Errorf("%w: %q", ErrUnknownKey, env.KeyID)
	}
	payload, err := Decode(env.Payload)
	if err != nil || len(payload) > MaxEnvelopePayload {
		return fmt.Errorf("%w: payload is not canonical base64url or is too large", ErrBadSignature)
	}
	sig, err := Decode(env.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, envelopeMessage(prefix, payload), sig) {
		return fmt.Errorf("%w: envelope", ErrBadSignature)
	}
	if err := json.Unmarshal(payload, out); err != nil {
		return fmt.Errorf("protocol: payload: %w", err)
	}
	return nil
}

// SealConfig signs a config with a server key.
func SealConfig(key ed25519.PrivateKey, c Config) (Envelope, error) {
	return seal(configPrefix, key, c)
}

// OpenConfig verifies a config envelope against the server keys the caller trusts and decodes it into out. An
// envelope naming a key not in keys returns ErrUnknownKey; a signature that does not match returns
// ErrBadSignature. out is written only after the signature verifies. The caller still validates the config
// (Config.Validate, device id, seq).
func OpenConfig(env Envelope, keys []ed25519.PublicKey, out *Config) error {
	return open(configPrefix, env, keys, out)
}

// SealRemoval signs a removal with a server key.
func SealRemoval(key ed25519.PrivateKey, r Removal) (Envelope, error) {
	return seal(configPrefix, key, r)
}

// OpenRemoval verifies a removal envelope against the server keys the caller trusts and returns the device id
// it names, which the caller compares with its own.
func OpenRemoval(env Envelope, keys []ed25519.PublicKey) (string, error) {
	var r Removal
	if err := open(configPrefix, env, keys, &r); err != nil {
		return "", err
	}
	if err := r.Validate(); err != nil {
		return "", err
	}
	return r.Removed, nil
}

// SealRelease signs a release with a release key.
func SealRelease(key ed25519.PrivateKey, r Release) (Envelope, error) {
	return seal(releasePrefix, key, r)
}

// OpenRelease verifies a release envelope against the release keys the caller trusts and decodes it into out.
// The caller still validates the release (Release.Validate, platform, version).
func OpenRelease(env Envelope, keys []ed25519.PublicKey, out *Release) error {
	return open(releasePrefix, env, keys, out)
}

// SealCommands signs a heartbeat reply with a server key.
func SealCommands(key ed25519.PrivateKey, r HeartbeatReply) (Envelope, error) {
	return seal(commandsPrefix, key, r)
}

// OpenCommands verifies a heartbeat reply envelope against the server keys the caller trusts and checks that it
// answers this request: it must name deviceID and ts, the timestamp of the Agent-Signature header the heartbeat
// was sent with. A reply that verifies but names another device or timestamp returns ErrNotThisRequest. The
// commands are not checked here: the caller validates them (HeartbeatReply.Validate, Command.Validate) and may
// run the valid ones of a reply that breaks a limit.
func OpenCommands(env Envelope, keys []ed25519.PublicKey, deviceID string, ts int64) (HeartbeatReply, error) {
	var r HeartbeatReply
	if err := open(commandsPrefix, env, keys, &r); err != nil {
		return HeartbeatReply{}, err
	}
	if r.DeviceID != deviceID || r.TS != ts {
		return HeartbeatReply{}, fmt.Errorf("%w: device %q ts %d", ErrNotThisRequest, r.DeviceID, r.TS)
	}
	return r, nil
}
