// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"withmestra.com/agent/state"
)

func open(t *testing.T) (*Store, *state.Dir) {
	t.Helper()
	d, err := state.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	return s, d
}

func TestPutGetDelete(t *testing.T) {
	t.Parallel()
	s, _ := open(t)
	if _, ok, err := s.Get("a"); ok || err != nil {
		t.Fatalf("missing key: ok=%v err=%v", ok, err)
	}
	if err := s.Put("a", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put("a", []byte("two")); err != nil {
		t.Fatal(err)
	}
	v, ok, err := s.Get("a")
	if err != nil || !ok || string(v) != "two" {
		t.Fatalf("got %q %v %v", v, ok, err)
	}
	if err := s.Delete("a"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("a"); err != nil {
		t.Fatalf("deleting a missing key: %v", err)
	}
	if _, ok, _ := s.Get("a"); ok {
		t.Fatal("still there after delete")
	}
}

func TestEmptyValueIsKept(t *testing.T) {
	t.Parallel()
	s, _ := open(t)
	if err := s.Put("e", nil); err != nil {
		t.Fatal(err)
	}
	v, ok, _ := s.Get("e")
	if !ok || len(v) != 0 {
		t.Fatalf("got %q %v", v, ok)
	}
}

func TestKeyRules(t *testing.T) {
	t.Parallel()
	s, d := open(t)
	good := []string{"a", "A.b_c-9", strings.Repeat("k", 128), ".hidden", "a.val", ".tmp-x-1"}
	for _, k := range good {
		if err := s.Put(k, []byte("x")); err != nil {
			t.Errorf("Put(%q): %v", k, err)
		}
		if v, ok, _ := s.Get(k); !ok || string(v) != "x" {
			t.Errorf("Get(%q) = %q %v", k, v, ok)
		}
	}
	bad := []string{"", ".", "..", strings.Repeat("k", 129), "a/b", "a\\b", "a b", "é", "a\x00b", "../x"}
	for _, k := range bad {
		if err := s.Put(k, []byte("x")); !errors.Is(err, ErrBadKey) {
			t.Errorf("Put(%q) = %v, want ErrBadKey", k, err)
		}
		if _, _, err := s.Get(k); !errors.Is(err, ErrBadKey) {
			t.Errorf("Get(%q) = %v, want ErrBadKey", k, err)
		}
		if err := s.Delete(k); !errors.Is(err, ErrBadKey) {
			t.Errorf("Delete(%q) = %v, want ErrBadKey", k, err)
		}
	}
	// Nothing escaped the store folder.
	if _, err := os.Stat(filepath.Join(filepath.Dir(d.Path("store")), "x.val")); err == nil {
		t.Fatal("a value was written outside the store folder")
	}
}

func TestValueLimit(t *testing.T) {
	t.Parallel()
	s, _ := open(t)
	if err := s.Put("k", bytes.Repeat([]byte("v"), MaxValue)); err != nil {
		t.Fatalf("exactly 64 KiB: %v", err)
	}
	if err := s.Put("k", bytes.Repeat([]byte("v"), MaxValue+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("64 KiB + 1: %v", err)
	}
	v, _, _ := s.Get("k")
	if len(v) != MaxValue {
		t.Fatalf("a refused write changed the value: %d bytes", len(v))
	}
}

func TestTotalLimit(t *testing.T) {
	t.Parallel()
	s, _ := open(t)
	full := bytes.Repeat([]byte("v"), MaxValue)
	n := MaxTotal / MaxValue // 80 values of 64 KiB fill the store exactly
	for i := 0; i < n; i++ {
		if err := s.Put(fmt.Sprintf("k%d", i), full); err != nil {
			t.Fatalf("key %d: %v", i, err)
		}
	}
	if err := s.Put("extra", []byte("x")); !errors.Is(err, ErrFull) {
		t.Fatalf("over the total: %v", err)
	}
	// Replacing a value in a full store is fine when it does not grow.
	if err := s.Put("k0", []byte("small")); err != nil {
		t.Fatalf("shrinking replace: %v", err)
	}
	if err := s.Put("extra", bytes.Repeat([]byte("x"), 1000)); err != nil {
		t.Fatalf("after freeing space: %v", err)
	}
	if err := s.Delete("k1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Put("k2", full); err != nil {
		t.Fatalf("same-size replace: %v", err)
	}
}

func TestSurvivesReopenAndCleansTemp(t *testing.T) {
	t.Parallel()
	s, d := open(t)
	if err := s.Put("keep", []byte("v")); err != nil {
		t.Fatal(err)
	}
	tmp := d.Path("store", ".tmp-keep.val-123")
	if err := os.WriteFile(tmp, []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	s2, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tmp); err == nil {
		t.Fatal("temporary file was not removed")
	}
	if v, ok, _ := s2.Get("keep"); !ok || string(v) != "v" {
		t.Fatalf("got %q %v", v, ok)
	}
}

func TestConcurrentPuts(t *testing.T) {
	t.Parallel()
	s, _ := open(t)
	done := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() { done <- s.Put("same", []byte(fmt.Sprint(i))) }()
	}
	for i := 0; i < 8; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if _, ok, _ := s.Get("same"); !ok {
		t.Fatal("value lost")
	}
}

func TestWipeDeletesEveryValue(t *testing.T) {
	t.Parallel()
	s, d := open(t)
	for _, k := range []string{"a", "b"} {
		if err := s.Put(k, []byte("v")); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Wipe(); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Get("a"); ok {
		t.Fatal("a value survived the wipe")
	}
	if _, err := os.Stat(d.Path("store")); !os.IsNotExist(err) {
		t.Fatalf("store/ after a wipe: %v", err)
	}
	if err := s.Put("c", []byte("v")); err != nil {
		t.Fatalf("put after a wipe: %v", err)
	}
}
