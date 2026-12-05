// SPDX-License-Identifier: Apache-2.0

// Package device is the agent's view of the machine it runs on: the operations the local device API and the
// server's commands need (screenshot, volume, display power, reboot). Each platform supplies an Ops; Fake is the
// in-memory one the tests use.
package device

import (
	"context"
	"errors"
)

// ErrUnsupported is returned by an operation this device cannot do (no audio mixer, no way to blank the display).
// The device API reports it as "unsupported".
var ErrUnsupported = errors.New("device: not supported on this device")

// Info describes the device. Empty fields are omitted from the API.
type Info struct {
	DeviceID     string `json:"device_id,omitempty"`
	Hostname     string `json:"hostname,omitempty"`
	Platform     string `json:"platform,omitempty"`
	AgentVersion string `json:"agent_version,omitempty"`
}

// Ops are the things the agent can do to the machine. Implementations must be safe for concurrent use.
type Ops interface {
	Info() Info
	Reboot(ctx context.Context) error
	// Screenshot returns the current screen as a PNG.
	Screenshot(ctx context.Context) ([]byte, error)
	// Volume returns the output volume, 0 to 100.
	Volume(ctx context.Context) (int, error)
	SetVolume(ctx context.Context, level int) error
	// DisplayPower reports whether the display is on.
	DisplayPower(ctx context.Context) (bool, error)
	SetDisplayPower(ctx context.Context, on bool) error
}
