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

// permanent reports whether an error will not go away by trying again.
func permanent(err error) bool {
	var se *client.StatusError
	if errors.Is(err, client.ErrNotFound) || errors.Is(err, client.ErrBadReply) {
		return true // not a server speaking this protocol at this address
	}
	return errors.As(err, &se) && !se.Temporary() && se.Status != 401
}

// PendingFile is the name, in the state directory, of the pairing in progress: the code shown and the id to
// poll, so a restart resumes the same pairing instead of showing a new code.
const PendingFile = "pairing-pending.json"

type pending struct {
	ServerURL string `json:"server_url"`
	DeviceKey string `json:"device_key"` // the public key the pairing was started with
	PairID    string `json:"pair_id"`
	Code      string `json:"code"`
	PollAfter int    `json:"poll_after_s"`
}

func (p pending) started() protocol.PairStarted {
	return protocol.PairStarted{PairID: p.PairID, Code: p.Code, PollAfterS: p.PollAfter}
}

// loadPending returns the saved pairing in progress for serverURL and the device key, if there is a usable
// one. One that belongs to another server or another key is removed: its polls could never be signed.
func loadPending(d *state.Dir, serverURL, deviceKey string) (protocol.PairStarted, bool) {
	var p pending
	ok, err := d.ReadJSON(PendingFile, &p)
	if err != nil || !ok {
		return protocol.PairStarted{}, false
	}
	if p.ServerURL != serverURL || p.DeviceKey != deviceKey || p.started().Validate() != nil {
		_ = ForgetPending(d)
		return protocol.PairStarted{}, false
	}
	return p.started(), true
}

// ForgetPending removes the pairing in progress, if any.
func ForgetPending(d *state.Dir) error {
	if err := d.Remove(PendingFile); err != nil {
		return fmt.Errorf("agent: %w", err)
	}
	return nil
}

// Pair pairs the device with the server c talks to. It starts pairing, calls show with the code, and polls
// until an operator claims it; then it saves pairing.json in d and returns. The pairing in progress is kept in
// d, so after a restart Pair shows the same code and carries on polling. A code that expires is replaced: show
// is called again with the new one. Network and server errors are retried with a delay that starts at one
// second and doubles to one minute, through sleep; Pair returns only when paired, when ctx ends, or on an
// error that retrying cannot fix. A claim whose answer is not valid (no keys, a bad device id) is dropped and
// pairing starts again with a new code, after a wait that grows the same way. A new pairing never inherits an old config: the stored one is removed just
// before pairing.json is written.
func Pair(ctx context.Context, c *client.Client, show func(code string), d *state.Dir, sleep Sleeper) error {
	host, _ := os.Hostname()
	req := protocol.PairRequest{
		PublicKey:    protocol.EncodePublicKey(c.PublicKey()),
		Platform:     runtime.GOOS + "-" + runtime.GOARCH,
		AgentVersion: Version,
		Hostname:     host,
	}
	backoff, badClaimWait := firstBackoff, firstBackoff
	for {
		started, resumed := loadPending(d, c.BaseURL(), req.PublicKey)
		if !resumed {
			var err error
			started, err = c.Pair(ctx, req)
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if permanent(err) {
					return err
				}
				err = sleep(ctx, backoff)
				backoff = min(backoff*2, maxBackoff)
				if err != nil {
					return err
				}
				continue
			}
			p := pending{c.BaseURL(), req.PublicKey, started.PairID, started.Code, started.PollAfterS}
			if err := d.WriteJSON(PendingFile, p); err != nil {
				return err
			}
		}
		backoff = firstBackoff
		show(started.Code)
		interval := time.Duration(started.PollAfterS) * time.Second
		claimed, err := pollUntilClaimed(ctx, c, started.PairID, interval, sleep, &backoff)
		if err != nil {
			return err
		}
		if claimed == nil { // expired: forget it and get a new code
			if err := ForgetPending(d); err != nil {
				return err
			}
			continue
		}
		if err := claimed.Validate(); err != nil {
			// The server claimed the code but its answer cannot be used. Nothing is stored; this pairing is
			// dropped and a fresh one (a new code) is started after a wait that grows with each bad answer.
			if err := ForgetPending(d); err != nil {
				return err
			}
			if err := sleep(ctx, badClaimWait); err != nil {
				return err
			}
			badClaimWait = min(badClaimWait*2, maxBackoff)
			continue
		}
		if err := d.Remove(ConfigFile); err != nil {
			return fmt.Errorf("pairing: %w", err)
		}
		pr := Pairing{ServerURL: c.BaseURL(), DeviceID: claimed.DeviceID, ServerKeys: claimed.ServerKeys}
		if err := d.WriteJSON(PairingFile, pr); err != nil {
			return err
		}
		return ForgetPending(d)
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
		return fmt.Errorf("already paired (%s in the state directory); run 'mestra-agent reset' first to pair again", PairingFile)
	}
	key, err := devicekey.LoadOrCreate(d)
	if err != nil {
		return err
	}
	return Pair(ctx, client.New(serverURL, key, "", now), show, d, sleep)
}
