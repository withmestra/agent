// SPDX-License-Identifier: Apache-2.0

package devicekey

import (
	"os"
	"runtime"
	"testing"

	"withmestra.com/agent/state"
)

func open(t *testing.T) *state.Dir {
	t.Helper()
	d, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDeviceKeyPersists(t *testing.T) {
	t.Parallel()
	d := open(t)
	k1, err := LoadOrCreate(d)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadOrCreate(d)
	if err != nil {
		t.Fatal(err)
	}
	if !k1.Equal(k2) {
		t.Fatal("second call returned a different key")
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(d.Path("device.key"))
		if err != nil {
			t.Fatal(err)
		}
		if m := fi.Mode().Perm(); m != 0o600 {
			t.Fatalf("mode %o, want 600", m)
		}
	}
}

func TestDeviceKeyCorrupt(t *testing.T) {
	t.Parallel()
	for name, content := range map[string]string{
		"truncated": "AAAA\n",
		"garbage":   "!!!not base64!!!\n",
		"empty":     "",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := open(t)
			if _, err := LoadOrCreate(d); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(d.Path("device.key"), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadOrCreate(d); err == nil {
				t.Fatal("corrupt key file accepted")
			}
			b, _ := os.ReadFile(d.Path("device.key"))
			if string(b) != content {
				t.Fatal("corrupt key file was overwritten")
			}
		})
	}
}

func TestDeviceKeyTightensMode(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("no unix modes")
	}
	d := open(t)
	if _, err := LoadOrCreate(d); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d.Path("device.key"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(d); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(d.Path("device.key"))
	if m := fi.Mode().Perm(); m != 0o600 {
		t.Fatalf("mode %o, want 600", m)
	}
}
