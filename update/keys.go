// SPDX-License-Identifier: Apache-2.0

package update

import (
	"crypto/ed25519"
	"fmt"
	"strings"

	"withmestra.com/agent/protocol"
)

// CompiledKeys are the release keys of this build: comma separated base64url public keys, set when the agent
// is built:
//
//	go build -ldflags "-X withmestra.com/agent/update.CompiledKeys=<key>[,<key>...]" ./cmd/mestra-agent
//
// A build with none cannot update itself. Keys come from `mestra-agent release keygen`.
var CompiledKeys string

// ParseKeys decodes a comma separated list of base64url public keys. Empty entries are ignored.
func ParseKeys(list string) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for _, s := range strings.Split(list, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		k, err := protocol.ParsePublicKey(s)
		if err != nil {
			return nil, fmt.Errorf("update: release key %q: %w", s, err)
		}
		keys = append(keys, k)
	}
	return keys, nil
}
