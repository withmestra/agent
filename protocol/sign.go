// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Errors a verifier returns. They are wrapped with detail; test with errors.Is.
var (
	// ErrBadSignature: the signature header is malformed, or the signature does not match.
	ErrBadSignature = errors.New("protocol: bad signature")
	// ErrClock: the request's timestamp is more than ClockWindow from the verifier's clock.
	ErrClock = errors.New("protocol: timestamp outside the clock window")
	// ErrUnknownKey: an envelope names a key the verifier does not hold.
	ErrUnknownKey = errors.New("protocol: unknown key")
)

// ClockWindow is how far a request's timestamp may differ from the server's clock, inclusive.
const ClockWindow = 300 * time.Second

const (
	requestPrefix = "mestra-agent-v1\n"
	// Envelope signing prefixes, one per purpose, so a signature made for one kind of envelope never verifies as
	// another: configs (and removals), releases, and heartbeat replies (commands).
	configPrefix   = "mestra-agent-config-v1\n"
	releasePrefix  = "mestra-agent-release-v1\n"
	commandsPrefix = "mestra-agent-commands-v1\n"
	headerVersion  = "v1"
)

var b64 = base64.RawURLEncoding

// Encode returns b as base64url without padding, the encoding of every binary value on the wire.
func Encode(b []byte) string { return b64.EncodeToString(b) }

// Decode reads canonical base64url without padding. It refuses padding, line breaks (which Go's decoder skips),
// and non-canonical trailing bits: the input must be exactly what Encode would produce.
func Decode(s string) ([]byte, error) {
	b, err := b64.Strict().DecodeString(s)
	if err != nil {
		return nil, err
	}
	if Encode(b) != s {
		return nil, errors.New("not canonical base64url")
	}
	return b, nil
}

// ParsePublicKey reads an Ed25519 public key in its wire form.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := Decode(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("not a base64url Ed25519 public key")
	}
	return ed25519.PublicKey(b), nil
}

// EncodePublicKey returns a public key's wire form.
func EncodePublicKey(pub ed25519.PublicKey) string { return Encode(pub) }

// KeyID names a public key: the first 16 bytes of its SHA-256, as 32 lowercase hex digits.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:16])
}

func requestMessage(ts int64, method, pathQuery string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(requestPrefix + method + "\n" + pathQuery + "\n" + strconv.FormatInt(ts, 10) + "\n" + hex.EncodeToString(sum[:]))
}

// SignRequest returns the Agent-Signature header value for a request. id is the device ID, or the pair ID for
// the requests that precede a device ID; ts is unix seconds; method is the upper-case HTTP method; pathQuery is the
// request target exactly as sent ("/agent/v1/config?x=1"); body is the request body (nil for none).
func SignRequest(key ed25519.PrivateKey, id string, ts int64, method, pathQuery string, body []byte) string {
	sig := ed25519.Sign(key, requestMessage(ts, method, pathQuery, body))
	return headerVersion + " id=" + id + " ts=" + strconv.FormatInt(ts, 10) + " sig=" + Encode(sig)
}

type header struct {
	id  string
	ts  int64
	sig []byte
}

func parseHeader(h string) (header, error) {
	bad := func(why string) (header, error) { return header{}, fmt.Errorf("%w: %s", ErrBadSignature, why) }
	parts := strings.Split(h, " ")
	if len(parts) != 4 || parts[0] != headerVersion {
		return bad("malformed header")
	}
	var out header
	for i, want := range []string{"id=", "ts=", "sig="} {
		if !strings.HasPrefix(parts[i+1], want) {
			return bad("malformed header")
		}
	}
	out.id = strings.TrimPrefix(parts[1], "id=")
	if !ValidID(out.id) {
		return bad("bad id")
	}
	tsText := strings.TrimPrefix(parts[2], "ts=")
	ts, err := strconv.ParseInt(tsText, 10, 64)
	if err != nil || ts < 0 || strconv.FormatInt(ts, 10) != tsText {
		return bad("bad timestamp")
	}
	out.ts = ts
	sig, err := Decode(strings.TrimPrefix(parts[3], "sig="))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return bad("bad signature encoding")
	}
	out.sig = sig
	return out, nil
}

// MaxIDLen is the longest id (pair id, device id, command id) the protocol allows.
const MaxIDLen = 64

// ValidID reports whether s is an id in the protocol's one grammar: 1 to 64 bytes of A-Z a-z 0-9 - _
func ValidID(s string) bool {
	if s == "" || len(s) > MaxIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// HeaderID returns the id a signature header names, without checking the signature, so a server can look up
// the key to verify with.
func HeaderID(h string) (string, error) {
	p, err := parseHeader(h)
	return p.id, err
}

// HeaderTS returns the timestamp a signature header carries, without checking the signature. A server copies it
// into its signed heartbeat reply (see SealCommands) after verifying the request.
func HeaderTS(h string) (int64, error) {
	p, err := parseHeader(h)
	return p.ts, err
}

// VerifyRequest checks an Agent-Signature header against the request as received and returns the id it names.
// The signature is checked first (ErrBadSignature), then the timestamp against now (ErrClock): the window is
// ClockWindow either side of now, inclusive. On ErrClock the id is still returned.
func VerifyRequest(h string, pub ed25519.PublicKey, method, pathQuery string, body []byte, now time.Time) (string, error) {
	p, err := parseHeader(h)
	if err != nil {
		return "", err
	}
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, requestMessage(p.ts, method, pathQuery, body), p.sig) {
		return "", fmt.Errorf("%w: does not match the request", ErrBadSignature)
	}
	skew := now.Sub(time.Unix(p.ts, 0))
	if skew < -ClockWindow || skew > ClockWindow {
		return p.id, fmt.Errorf("%w: off by %s", ErrClock, skew.Round(time.Second))
	}
	return p.id, nil
}
