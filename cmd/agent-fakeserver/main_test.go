// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeysAreCreatedOnceWithOwnerOnlyMode(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "keys", "server.key")
	k1, err := loadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("stat %v mode %v", err, info.Mode())
	}
	k2, err := loadOrCreateKey(path)
	if err != nil || !k1.Equal(k2) {
		t.Fatalf("reloaded key differs (err %v)", err)
	}
}

func TestBadKeyFileIsRefused(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "server.key")
	if err := os.WriteFile(path, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateKey(path); err == nil {
		t.Fatal("garbage accepted as a key")
	}
}

func TestKeysFlagIsRequired(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	err := run(nil, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "--keys") {
		t.Fatalf("err %v", err)
	}
}
