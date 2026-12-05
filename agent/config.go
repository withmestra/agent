// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"withmestra.com/agent/client"
	"withmestra.com/agent/protocol"
	"withmestra.com/agent/state"
)

// ConfigFile is the name, in the state directory, of the last config the device accepted.
const ConfigFile = "config.json"

// deviceKeyFile is the device's private key; see package devicekey.
const deviceKeyFile = "device.key"

var (
	// ErrRemoved: the server sent a removal, signed by a key the device pins, that names this device. Fetch
	// erases nothing; the caller decides what to do (see Reset).
	ErrRemoved = errors.New("agent: the server removed this device")
	// ErrNotPaired: there is no pairing in the state directory.
	ErrNotPaired = errors.New("agent: the device is not paired")
)

// storedConfig is what ConfigFile holds: the signed envelope exactly as the server sent it, the ETag that came
// with it and its seq. The payload is verified before it is stored, so loading it needs no keys.
type storedConfig struct {
	Envelope protocol.Envelope `json:"envelope"`
	ETag     string            `json:"etag"`
	Seq      int64             `json:"seq"`
}

func readStored(d *state.Dir) (sc storedConfig, cfg protocol.Config, ok bool, err error) {
	if ok, err = d.ReadJSON(ConfigFile, &sc); err != nil || !ok {
		return storedConfig{}, protocol.Config{}, false, err
	}
	payload, err := protocol.Decode(sc.Envelope.Payload)
	if err == nil {
		err = json.Unmarshal(payload, &cfg)
	}
	if err == nil {
		err = cfg.Validate()
	}
	if err == nil && cfg.Seq != sc.Seq {
		err = errors.New("seq does not match the payload")
	}
	if err != nil {
		return storedConfig{}, protocol.Config{}, false, fmt.Errorf("agent: stored %s is corrupt: %w", ConfigFile, err)
	}
	return sc, cfg, true, nil
}

// LoadConfig returns the last config the device accepted; ok is false when there is none yet. It reads local
// files only, so a device that restarts with no network starts from it.
//
// A stored config that belongs to a different device than the pairing (left from an earlier pairing) counts as
// none.
func LoadConfig(d *state.Dir) (cfg protocol.Config, ok bool, err error) {
	p, paired, err := LoadPairing(d)
	if err != nil || !paired {
		return protocol.Config{}, false, err
	}
	_, cfg, ok, err = readStored(d)
	if err != nil || !ok || cfg.DeviceID != p.DeviceID {
		return protocol.Config{}, false, err
	}
	return cfg, true, nil
}

// operatorDirs are the directories, in the state directory, that hold what an operator's apps left: installed
// bundles and their downloads, the media cache, and the app's store.
var operatorDirs = []string{"apps", "cache", "store"}

// Reset forgets the pairing in progress, the pairing, the stored config and the device key, so the device starts
// over with a new identity, and erases what the previous operator left in the state directory: the installed
// bundles and partial downloads, the media cache, the app's store and the watchdog's counts. The browser profile
// is outside the state directory; the caller erases it (Kiosk.ResetProfile). It is not an error for any of them to
// be missing. The agent must not be running (Run wipes its own parts before it calls Reset).
func Reset(d *state.Dir) error {
	for _, name := range []string{PendingFile, PairingFile, ConfigFile, deviceKeyFile, WatchdogFile, RebootFile} {
		if err := d.Remove(name); err != nil {
			return fmt.Errorf("agent: reset: %w", err)
		}
	}
	for _, dir := range operatorDirs {
		if err := emptyDir(d.Path(dir)); err != nil {
			return fmt.Errorf("agent: reset: %w", err)
		}
	}
	return nil
}

// emptyDir removes everything inside dir and leaves dir itself, so code that holds its path keeps working.
func emptyDir(dir string) error {
	es, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range es {
		errs = append(errs, os.RemoveAll(filepath.Join(dir, e.Name())))
	}
	return errors.Join(errs...)
}

// Syncer fetches the device's signed config, refuses anything it must not act on, and keeps the last good one.
type Syncer struct {
	c *client.Client
	d *state.Dir

	mu      sync.Mutex
	lastErr string
}

// NewSyncer returns a Syncer that fetches with c (which must be signing as the paired device) and stores in d.
func NewSyncer(c *client.Client, d *state.Dir) *Syncer { return &Syncer{c: c, d: d} }

// LastError is why the last Fetch refused what the server sent, for the device's status; it is empty after a
// config is accepted or confirmed unchanged. Network and server errors are returned by Fetch but are not
// refusals and are not recorded here.
func (s *Syncer) LastError() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastErr
}

func (s *Syncer) setLastError(msg string) {
	s.mu.Lock()
	s.lastErr = msg
	s.mu.Unlock()
}

// refuse records err as the reason a config was refused and returns it.
func (s *Syncer) refuse(err error) error {
	s.setLastError(err.Error())
	return err
}

func parseKeys(in []string) ([]ed25519.PublicKey, error) {
	out := make([]ed25519.PublicKey, 0, len(in))
	for _, k := range in {
		p, err := protocol.ParsePublicKey(k)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// Fetch asks the server for the config, sending the stored ETag. cfg is always the config the device should
// run: the new one when changed is true, otherwise the stored one (zero when there is none). An error never
// replaces the stored config:
//
//   - a refusal (a bad signature or unknown key, a device_id that is not this device's, settings that do not
//     validate, a seq not above the stored one) is recorded for LastError;
//   - ErrRemoved when the server sent a verified removal naming this device; nothing is erased here;
//   - client.ErrUnknownDevice when the server answered an unsigned 401 unknown_device, which never erases
//     anything either;
//   - any other error is a network or server failure to try again.
//
// A config that carries server_keys replaces the pinned set. The config is stored first and pairing.json
// second; if the device stops in between, the next Fetch adopts the keys of the stored config, which was
// verified when it was stored. So the keys pinned are never behind the config the device runs from.
func (s *Syncer) Fetch(ctx context.Context) (cfg protocol.Config, changed bool, err error) {
	pairing, ok, err := LoadPairing(s.d)
	if err != nil {
		return cfg, false, err
	}
	if !ok {
		return cfg, false, ErrNotPaired
	}
	stored, cfg, have, rerr := readStored(s.d)
	switch {
	case rerr != nil:
		// A damaged file must not stop the device syncing: treat it as missing; the next accepted config
		// replaces it.
		s.setLastError(rerr.Error())
		stored, cfg, have = storedConfig{}, protocol.Config{}, false
	case have && cfg.DeviceID != pairing.DeviceID:
		// Left over from an earlier pairing: no floor, no keys to adopt, never returned.
		s.setLastError(fmt.Sprintf("ignoring the stored %s: it is for another device", ConfigFile))
		stored, cfg, have = storedConfig{}, protocol.Config{}, false
	}
	if have && cfg.ServerKeys != nil && !slices.Equal(cfg.ServerKeys, pairing.ServerKeys) {
		pairing.ServerKeys = slices.Clone(cfg.ServerKeys)
		if err := s.d.WriteJSON(PairingFile, pairing); err != nil {
			return cfg, false, err
		}
	}
	keys, err := parseKeys(pairing.ServerKeys)
	if err != nil {
		return cfg, false, fmt.Errorf("agent: pinned server keys in %s: %w", PairingFile, err)
	}
	etag := ""
	if have {
		etag = stored.ETag
	}
	rep, err := s.c.Config(ctx, etag)
	if err != nil {
		return cfg, false, err
	}
	switch {
	case rep.NotModified:
		// Unsigned, so it says nothing about the last refusal: LastError stays as it was.
		return cfg, false, nil
	case rep.Removed:
		id, err := protocol.OpenRemoval(rep.Envelope, keys)
		if err != nil {
			return cfg, false, s.refuse(fmt.Errorf("removal refused: %w", err))
		}
		if id != pairing.DeviceID {
			return cfg, false, s.refuse(errors.New("removal refused: it names another device"))
		}
		return cfg, false, ErrRemoved
	}

	if rep.ETag == "" {
		return cfg, false, s.refuse(errors.New("config refused: the reply has no ETag"))
	}
	var next protocol.Config
	if err := protocol.OpenConfig(rep.Envelope, keys, &next); err != nil {
		return cfg, false, s.refuse(fmt.Errorf("config refused: %w", err))
	}
	if err := next.Validate(); err != nil {
		return cfg, false, s.refuse(fmt.Errorf("config refused: %w", err))
	}
	if next.DeviceID != pairing.DeviceID {
		return cfg, false, s.refuse(errors.New("config refused: it is for another device"))
	}
	if have && next.Seq <= cfg.Seq {
		return cfg, false, s.refuse(fmt.Errorf("config refused: seq %d is not above the stored seq %d", next.Seq, cfg.Seq))
	}
	if err := s.d.WriteJSON(ConfigFile, storedConfig{Envelope: rep.Envelope, ETag: rep.ETag, Seq: next.Seq}); err != nil {
		return cfg, false, err
	}
	if next.ServerKeys != nil && !slices.Equal(next.ServerKeys, pairing.ServerKeys) {
		pairing.ServerKeys = slices.Clone(next.ServerKeys)
		if err := s.d.WriteJSON(PairingFile, pairing); err != nil {
			return cfg, false, err // repaired by the next Fetch
		}
	}
	s.setLastError("")
	return next, true, nil
}
