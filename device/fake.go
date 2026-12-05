// SPDX-License-Identifier: Apache-2.0

package device

import (
	"context"
	"sync"
)

// Fake is an in-memory Ops for tests. Set the exported fields before use; Operations records what was done (Calls returns a copy). Err, when
// set, is returned by every operation.
type Fake struct {
	mu sync.Mutex

	InfoValue  Info
	VolumeNow  int
	PowerOn    bool
	Screen     []byte
	Err        error
	Rebooted   int
	Operations []string
}

// NewFake returns a Fake that reports a small PNG-looking screenshot, volume 50 and the display on.
func NewFake() *Fake {
	return &Fake{
		InfoValue: Info{DeviceID: "dev-1", Hostname: "lobby", Platform: "linux-amd64", AgentVersion: "0.0.0"},
		VolumeNow: 50,
		PowerOn:   true,
		Screen:    []byte("\x89PNG\r\n\x1a\nfake"),
	}
}

func (f *Fake) note(op string) error {
	f.Operations = append(f.Operations, op)
	return f.Err
}

func (f *Fake) Info() Info {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.InfoValue
}

func (f *Fake) Reboot(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note("reboot"); err != nil {
		return err
	}
	f.Rebooted++
	return nil
}

func (f *Fake) Screenshot(context.Context) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note("screenshot"); err != nil {
		return nil, err
	}
	return f.Screen, nil
}

func (f *Fake) Volume(context.Context) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note("volume"); err != nil {
		return 0, err
	}
	return f.VolumeNow, nil
}

func (f *Fake) SetVolume(_ context.Context, level int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note("set-volume"); err != nil {
		return err
	}
	f.VolumeNow = level
	return nil
}

func (f *Fake) DisplayPower(context.Context) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note("power"); err != nil {
		return false, err
	}
	return f.PowerOn, nil
}

func (f *Fake) SetDisplayPower(_ context.Context, on bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note("set-power"); err != nil {
		return err
	}
	f.PowerOn = on
	return nil
}

// Calls returns a copy of the operations performed so far, in order.
func (f *Fake) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.Operations...)
}

var _ Ops = (*Fake)(nil)
