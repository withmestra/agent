// SPDX-License-Identifier: Apache-2.0

// Command agent-fakeserver runs the fake agent server (package fakeserver) for demos and manual tests.
//
// It keeps no state between runs except its keys, and its /admin/ routes have no authentication. It listens on
// 127.0.0.1 by default; it is a test tool, not for production, and not for a network you do not trust.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"withmestra.com/agent/fakeserver"
	"withmestra.com/agent/protocol"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "agent-fakeserver:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("agent-fakeserver", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:8088", "address to listen on")
	keys := fs.String("keys", "", "directory for server.key and release.key (created on first run)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keys == "" {
		return errors.New("--keys <dir> is required")
	}
	serverKey, err := loadOrCreateKey(filepath.Join(*keys, "server.key"))
	if err != nil {
		return err
	}
	releaseKey, err := loadOrCreateKey(filepath.Join(*keys, "release.key"))
	if err != nil {
		return err
	}
	srv := fakeserver.New(fakeserver.Options{ServerKey: serverKey, ReleaseKey: releaseKey,
		OnRotate: func(k []ed25519.PrivateKey) {
			// The first key is the one the server signs with; keep it so a restart does not strand devices.
			if err := saveKey(filepath.Join(*keys, "server.key"), k[0]); err != nil {
				fmt.Fprintln(stderr, "agent-fakeserver: cannot save the rotated key:", err)
			}
		}})

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "server public key:  %s\n", protocol.EncodePublicKey(serverKey.Public().(ed25519.PublicKey)))
	fmt.Fprintf(stdout, "release public key: %s\n", protocol.EncodePublicKey(releaseKey.Public().(ed25519.PublicKey)))
	fmt.Fprintf(stdout, "listening on http://%s (agent API under %s, admin API under /admin/)\n", ln.Addr(), protocol.BasePath)
	fmt.Fprintln(stdout, "The admin API has no authentication. This is a test tool, not for production.")
	fmt.Fprintf(stdout, "Try: curl http://%s/admin/pairs   then   curl -d '{\"code\":\"123456\"}' http://%s/admin/claim\n", ln.Addr(), ln.Addr())

	hs := &http.Server{Handler: srv, ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(shutdown)
	}()
	if err := hs.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// loadOrCreateKey reads an Ed25519 private key (PKCS#8 PEM) or creates one with mode 0600.
func loadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		return k, saveKey(path, k)
	}
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("%s: not a PEM file", path)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	k, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an Ed25519 key", path)
	}
	return k, nil
}

func saveKey(path string, k ed25519.PrivateKey) error {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
