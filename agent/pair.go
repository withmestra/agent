// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"

	"withmestra.com/agent/client"
	"withmestra.com/agent/devicekey"
	"withmestra.com/agent/protocol"
	"withmestra.com/agent/state"
)

// PairingFile is the name, in the state directory, of the file a successful pairing writes.
const PairingFile = "pairing.json"

// Version is the agent version sent when pairing. The command sets it from its build.
var Version = "dev"

const (
	firstBackoff = time.Second
	maxBackoff   = time.Minute
	minPoll      = time.Second
	maxPoll      = time.Minute
	defaultPoll  = 5 * time.Second
)

// Pairing is what the agent keeps after pairing: where its server is, who it is there, and the server keys it
// trusts.
type Pairing struct {
	ServerURL  string   `json:"server_url"`
	DeviceID   string   `json:"device_id"`
	ServerKeys []string `json:"server_keys"`
}

// LoadPairing reads the pairing; ok is false when the device is not paired.
func LoadPairing(d *state.Dir) (p Pairing, ok bool, err error) {
	ok, err = d.ReadJSON(PairingFile, &p)
	return p, ok, err
}

// validID reports whether s is an id in the protocol's grammar: 1 to 128 bytes of A-Z a-z 0-9 - _ .
func validID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// checkClaim validates a claimed pairing's reply before anything is saved.
func checkClaim(r protocol.PairResult) error {
	if !validID(r.DeviceID) {
		return errors.New("the server sent a device_id that is not a valid id")
	}
	if len(r.ServerKeys) == 0 || len(r.ServerKeys) > protocol.MaxServerKeys {
		return fmt.Errorf("the server sent %d server keys, want 1 to %d", len(r.ServerKeys), protocol.MaxServerKeys)
	}
	for _, k := range r.ServerKeys {
		if _, err := protocol.ParsePublicKey(k); err != nil {
			return fmt.Errorf("server key: %w", err)
		}
	}
	return nil
}

// permanent reports whether an error will not go away by trying again.
func permanent(err error) bool {
	var se *client.StatusError
	return errors.As(err, &se) && !se.Temporary() && se.Status != 401
}

// Pair pairs the device with the server c talks to. It starts pairing, calls show with the code, and polls
// until an operator claims it; then it saves pairing.json in d and returns. A code that expires is replaced:
// show is called again with the new one. Network and server errors are retried with a delay that starts at one
// second and doubles to one minute, through sleep; Pair returns only when paired, when ctx ends, or on an
// error that retrying cannot fix. Nothing already stored is changed before a claim succeeds.
func Pair(ctx context.Context, c *client.Client, show func(code string), d *state.Dir, sleep Sleeper) error {
	host, _ := os.Hostname()
	req := protocol.PairRequest{
		PublicKey:    protocol.EncodePublicKey(c.PublicKey()),
		Platform:     runtime.GOOS + "-" + runtime.GOARCH,
		AgentVersion: Version,
		Hostname:     host,
	}
	backoff := firstBackoff
	wait := func() error {
		err := sleep(ctx, backoff)
		backoff = min(backoff*2, maxBackoff)
		return err
	}
	for {
		started, err := c.Pair(ctx, req)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if permanent(err) {
				return err
			}
			if err := wait(); err != nil {
				return err
			}
			continue
		}
		backoff = firstBackoff
		show(started.Code)
		interval := defaultPoll
		if started.PollAfterS > 0 {
			interval = min(max(time.Duration(started.PollAfterS)*time.Second, minPoll), maxPoll)
		}
		claimed, err := pollUntilClaimed(ctx, c, started.PairID, interval, sleep, &backoff)
		if err != nil {
			return err
		}
		if claimed == nil {
			continue // expired: a new code
		}
		if err := checkClaim(*claimed); err != nil {
			return fmt.Errorf("pairing: %w", err)
		}
		return d.WriteJSON(PairingFile, Pairing{ServerURL: c.BaseURL(), DeviceID: claimed.DeviceID, ServerKeys: claimed.ServerKeys})
	}
}

// pollUntilClaimed polls until claimed (non-nil result), or the code is gone (nil result, nil error).
func pollUntilClaimed(ctx context.Context, c *client.Client, pairID string, interval time.Duration, sleep Sleeper, backoff *time.Duration) (*protocol.PairResult, error) {
	for {
		if err := sleep(ctx, interval); err != nil {
			return nil, err
		}
		res, ok, err := c.PollPair(ctx, pairID)
		switch {
		case err == nil && ok:
			return &res, nil
		case err == nil:
			*backoff = firstBackoff
		case errors.Is(err, client.ErrPairExpired), errors.Is(err, client.ErrUnknownDevice):
			// The server forgot this pairing (expired, or restarted): start over with a new code.
			return nil, nil
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case permanent(err):
			return nil, err
		default:
			if err := sleep(ctx, *backoff); err != nil {
				return nil, err
			}
			*backoff = min(*backoff*2, maxBackoff)
		}
	}
}

// PairNew loads or creates the device key in d and pairs with the server at serverURL. It is what the pair
// command runs.
func PairNew(ctx context.Context, serverURL string, show func(code string), d *state.Dir, sleep Sleeper, now func() time.Time) error {
	if err := client.ValidateBaseURL(serverURL); err != nil {
		return err
	}
	if _, ok, err := LoadPairing(d); err != nil {
		return err
	} else if ok {
		return fmt.Errorf("already paired (%s in the state directory); remove it to pair again", PairingFile)
	}
	key, err := devicekey.LoadOrCreate(d)
	if err != nil {
		return err
	}
	return Pair(ctx, client.New(serverURL, key, "", now), show, d, sleep)
}
