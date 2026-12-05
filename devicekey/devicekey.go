// SPDX-License-Identifier: Apache-2.0

// Package devicekey holds the device's Ed25519 identity.
//
// The key lives in the state directory as device.key: the 32-byte private
// seed encoded as unpadded base64url followed by a newline, mode 0600 on
// Unix. A missing file creates a new identity; a file that exists but cannot
// be decoded is an error, never a silent replacement, because a new key would
// make the device look like a different one to its server.
package devicekey

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"strings"

	"withmestra.com/agent/state"
)

const fileName = "device.key"

// LoadOrCreate returns the device key stored in d, generating and saving one
// first if none exists.
func LoadOrCreate(d *state.Dir) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(d.Path(fileName))
	if errors.Is(err, fs.ErrNotExist) {
		return create(d)
	}
	if err != nil {
		return nil, fmt.Errorf("devicekey: read: %w", err)
	}
	seed, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("devicekey: %s is corrupt: %w", fileName, err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("devicekey: %s is corrupt: seed is %d bytes, want %d", fileName, len(seed), ed25519.SeedSize)
	}
	if runtime.GOOS != "windows" {
		// An existing file with looser permissions is tightened.
		if err := os.Chmod(d.Path(fileName), 0o600); err != nil {
			return nil, fmt.Errorf("devicekey: chmod: %w", err)
		}
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func create(d *state.Dir) (ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("devicekey: generate: %w", err)
	}
	enc := base64.RawURLEncoding.EncodeToString(priv.Seed()) + "\n"
	if err := d.WriteFile(fileName, []byte(enc)); err != nil {
		return nil, fmt.Errorf("devicekey: save: %w", err)
	}
	return priv, nil
}
