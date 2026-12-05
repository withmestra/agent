// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
)

// Envelope is a signed message the device acts on: a config, signed by a server key, or a release, signed by a
// release key. Payload is the base64url of the JSON bytes that were signed; KeyID names the signing key (see
// KeyID); Sig is the base64url Ed25519 signature.
type Envelope struct {
	Payload string `json:"payload"`
	KeyID   string `json:"key_id"`
	Sig     string `json:"sig"`
}

func envelopeMessage(payload []byte) []byte { return append([]byte(envelopePrefix), payload...) }

// Seal marshals payload to JSON and signs it.
func Seal(key ed25519.PrivateKey, payload any) (Envelope, error) {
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
		Sig:     Encode(ed25519.Sign(key, envelopeMessage(b))),
	}, nil
}

// Open verifies an envelope against the keys the caller trusts and decodes its payload into out. An envelope
// naming a key not in keys returns ErrUnknownKey; a signature that does not match returns ErrBadSignature.
// Nothing is decoded into out unless the signature verifies.
func Open(env Envelope, keys []ed25519.PublicKey, out any) error {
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
		return fmt.Errorf("%w: payload is not base64url or is too large", ErrBadSignature)
	}
	sig, err := Decode(env.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, envelopeMessage(payload), sig) {
		return fmt.Errorf("%w: envelope", ErrBadSignature)
	}
	if err := json.Unmarshal(payload, out); err != nil {
		return fmt.Errorf("protocol: payload: %w", err)
	}
	return nil
}
