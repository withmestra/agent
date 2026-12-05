// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"withmestra.com/agent/protocol"
)

const releaseUsage = `usage:
  mestra-agent release keygen --out FILE
      make a release key: the private key goes to FILE (mode 0600), the public key to FILE.pub and to stdout
  mestra-agent release sign --key FILE --version V --platform P --url URL --file BUILD
      sign the build file BUILD and print the release envelope the server hands out. When BUILD is a Go build
      made with -ldflags "-X main.version=V", V must equal --version; any other file is signed with a note
`

// runRelease is the release command: tools for whoever builds and signs agents. A fork makes its own key,
// builds with it (see update.CompiledKeys) and signs its builds.
func runRelease(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, releaseUsage)
		return 2
	}
	var err error
	switch args[0] {
	case "keygen":
		err = releaseKeygen(args[1:], stdout, stderr)
	case "sign":
		err = releaseSign(args[1:], stdout, stderr)
	default:
		fmt.Fprint(stderr, releaseUsage)
		return 2
	}
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp), errors.Is(err, errUsage):
		return 2
	}
	fmt.Fprintf(stderr, "mestra-agent: release %s: %v\n", args[0], err)
	return 1
}

var errUsage = errors.New("usage")

func releaseKeygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("release keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "file for the private key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || fs.NArg() != 0 {
		fmt.Fprint(stderr, releaseUsage)
		return errUsage
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	// O_EXCL: a key that exists is never overwritten.
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, werr := fmt.Fprintln(f, protocol.Encode(priv.Seed()))
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		os.Remove(*out)
		return werr
	}
	text := protocol.EncodePublicKey(pub)
	if err := os.WriteFile(*out+".pub", []byte(text+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Fprintln(stdout, text)
	return nil
}

func loadReleaseKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := protocol.Decode(string(bytes.TrimSpace(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s is not a release key made by `release keygen`", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func releaseSign(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("release sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyFile := fs.String("key", "", "private key file from `release keygen`")
	version := fs.String("version", "", "release version, semver without a v prefix")
	platform := fs.String("platform", "", "platform, for example linux-amd64")
	url := fs.String("url", "", "https address the build will be downloaded from")
	file := fs.String("file", "", "the build to sign")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyFile == "" || *version == "" || *platform == "" || *url == "" || *file == "" || fs.NArg() != 0 {
		fmt.Fprint(stderr, releaseUsage)
		return errUsage
	}
	if err := checkBuiltVersion(*file, *version, stderr); err != nil {
		return err
	}
	key, err := loadReleaseKey(*keyFile)
	if err != nil {
		return err
	}
	f, err := os.Open(*file)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	rel := protocol.Release{Version: *version, Platform: *platform, URL: *url, SHA256: hex.EncodeToString(h.Sum(nil)), Size: size}
	if err := rel.Validate(); err != nil {
		return err
	}
	env, err := protocol.SealRelease(key, rel)
	if err != nil {
		return err
	}
	b, err := json.Marshal(env)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, string(b))
	return nil
}

// checkBuiltVersion refuses a build whose embedded version (set with -ldflags "-X main.version=...") is not the
// version it is being signed as: an agent that runs as one version but is signed as another would offer itself
// for update forever, or never. A file that is not a Go build, or was built without the flag, cannot be
// checked; that is said, and the signature is made anyway.
func checkBuiltVersion(file, version string, stderr io.Writer) error {
	info, err := buildinfo.ReadFile(file)
	if err != nil {
		fmt.Fprintf(stderr, "mestra-agent: note: %s has no readable Go build information; its version was not checked against %s\n", file, version)
		return nil
	}
	for _, s := range info.Settings {
		if s.Key != "-ldflags" {
			continue
		}
		if built, ok := ldflagsVersion(s.Value); ok {
			if built != version {
				return fmt.Errorf("%s was built as version %s, not %s", file, built, version)
			}
			return nil
		}
	}
	fmt.Fprintf(stderr, "mestra-agent: note: %s was not built with -X main.version; its version was not checked against %s\n", file, version)
	return nil
}

// ldflagsVersion finds the value given to -X main.version in a -ldflags string.
func ldflagsVersion(flags string) (string, bool) {
	const name = "main.version="
	for from := 0; ; {
		i := strings.Index(flags[from:], name)
		if i < 0 {
			return "", false
		}
		i += from
		from = i + len(name)
		if i > 0 && !strings.ContainsRune(" \t\"'", rune(flags[i-1])) {
			continue // another package's main.version, such as "x/main.version="
		}
		rest := flags[from:]
		end := strings.IndexAny(rest, " \t\"'")
		if end < 0 {
			end = len(rest)
		}
		return rest[:end], true
	}
}
