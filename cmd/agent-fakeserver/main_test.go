// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestKeysAreCreatedOnceWithOwnerOnlyMode(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "keys", "server.key")
	k1, err := loadOrCreateKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) { // Windows has no unix modes
		t.Fatalf("stat %v mode %v", err, info.Mode())
	}
	k2, err := loadOrCreateKeys(path)
	if err != nil || len(k2) != 1 || !k1[0].Equal(k2[0]) {
		t.Fatalf("reloaded key differs (err %v)", err)
	}
}

func TestBadKeyFileIsRefused(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "server.key")
	if err := os.WriteFile(path, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateKeys(path); err == nil {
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

func TestAllRotatedKeysAreSaved(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "server.key")
	k, err := loadOrCreateKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	more, _ := loadOrCreateKeys(filepath.Join(t.TempDir(), "other.key"))
	set := []ed25519.PrivateKey{more[0], k[0]}
	if err := saveKeys(path, set); err != nil {
		t.Fatal(err)
	}
	got, err := loadOrCreateKeys(path)
	if err != nil || len(got) != 2 || !got[0].Equal(set[0]) || !got[1].Equal(set[1]) {
		t.Fatalf("reloaded %d keys, err %v", len(got), err)
	}
	if info, _ := os.Stat(path); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 { // Windows has no unix modes
		t.Fatalf("mode %v", info.Mode())
	}
}

func TestLoopback(t *testing.T) {
	t.Parallel()
	for addr, want := range map[string]bool{"127.0.0.1:8088": true, "localhost:1": true, "[::1]:9": true,
		":8088": false, "0.0.0.0:1": false, "192.168.1.5:1": false} {
		if got := loopback(addr); got != want {
			t.Errorf("loopback(%q) = %v", addr, got)
		}
	}
}
