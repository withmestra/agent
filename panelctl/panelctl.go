// SPDX-License-Identifier: Apache-2.0

// Package panelctl controls the display panel named in a device's settings. It wraps the Mestra Panels module
// (withmestra.com/panels): the settings select a built-in or inline profile, a transport and its address, and
// the module's own checks decide what may be opened (a LAN panel must be on the machine's own subnet, only
// documented control ports or the approved extra ports are dialled).
//
// A Control is long-lived. The settings can change while the agent runs, so a Control is created once and
// told about each new set of settings with Reconfigure. It serialises its callers, because a panel driver
// handles one exchange at a time, and it reconnects on demand when the connection was lost or could not be
// made.
package panelctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"
	"sync"

	"withmestra.com/agent/protocol"
	"withmestra.com/panels"
	"withmestra.com/panels/profile"
)

var (
	// ErrNoPanel means no panel is configured.
	ErrNoPanel = errors.New("panelctl: no display panel is configured")
	// ErrBadValue means a command's value is missing or not one the command takes.
	ErrBadValue = errors.New("panelctl: bad value for the command")
)

// Opener makes the connection to a panel. panels.Open and panels.OpenDevice are the real ones; tests replace it
// to put a simulated panel behind the Control.
type Opener func(ctx context.Context, cfg panels.Config, sleep panels.Sleeper, opts ...panels.Option) (panels.Driver, io.Closer, error)

// Control is the panel the agent controls. The zero value is not usable; call New or NewIdle. It implements the
// local device API's panel interface and is safe for concurrent use.
type Control struct {
	opts []panels.Option

	mu       sync.Mutex
	settings *protocol.PanelSettings
	prof     profile.Profile
	cfg      panels.Config
	extra    []int
	drv      panels.Driver
	closer   io.Closer
	open     Opener
	sleep    panels.Sleeper
}

// New returns a Control for the panel in s, opening it now. opts are passed to panels.Open for every
// connection (for example panels.WithLocalNet); the extra ports in s are added to them. The settings are
// validated first, and nothing is opened when they are refused.
func New(s protocol.PanelSettings, opts ...panels.Option) (*Control, error) {
	c := NewIdle(opts...)
	if err := c.Reconfigure(&s); err != nil {
		return nil, err
	}
	return c, nil
}

// NewIdle returns a Control with no panel. Reconfigure gives it one.
func NewIdle(opts ...panels.Option) *Control {
	return &Control{opts: opts, open: realOpen, sleep: panels.RealSleeper}
}

// SetOpener replaces how connections are made and the sleeper the panel driver waits with. It is for tests; call
// it before Reconfigure.
func (c *Control) SetOpener(o Opener, sleep panels.Sleeper) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if o != nil {
		c.open = o
	}
	if sleep != nil {
		c.sleep = sleep
	}
}

func realOpen(ctx context.Context, cfg panels.Config, sleep panels.Sleeper, opts ...panels.Option) (panels.Driver, io.Closer, error) {
	// The settings name a serial port as a device path on Linux and macOS; the Panels module opens those
	// through OpenDevice, and COM names through Open.
	if cfg.Transport == "serial" && strings.HasPrefix(cfg.Port, "/dev/") {
		path := cfg.Port
		cfg.Port = ""
		return panels.OpenDevice(ctx, path, cfg, sleep, opts...)
	}
	return panels.Open(ctx, cfg, sleep, opts...)
}

// Reconfigure points the Control at the panel in s, or at no panel when s is nil. Settings equal to the ones
// already in use change nothing (the connection is kept). The settings are validated; on an error the previous
// panel keeps working. A connection that cannot be made now is not an error here: it is retried by the next
// call, and the error is returned by Status and Do.
func (c *Control) Reconfigure(s *protocol.PanelSettings) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s == nil {
		c.closeLocked()
		c.settings = nil
		return nil
	}
	if c.settings != nil && reflect.DeepEqual(*c.settings, *s) {
		return nil
	}
	if err := s.Validate(); err != nil {
		return fmt.Errorf("panelctl: %w", err)
	}
	prof, err := s.ResolveProfile()
	if err != nil {
		return fmt.Errorf("panelctl: %w", err)
	}
	cp := *s
	cp.Profile = append([]byte(nil), s.Profile...)
	cp.ExtraPorts = append([]int(nil), s.ExtraPorts...)
	c.closeLocked()
	c.settings = &cp
	c.prof = prof
	c.extra = cp.ExtraPorts
	c.cfg = panels.Config{Transport: s.Transport, Port: s.Port, Baud: s.Baud, Host: s.Host, SetID: s.SetID, Profile: prof}
	// A failed connection is retried on demand; the settings themselves are good.
	_ = c.connectLocked(context.Background())
	return nil
}

// Configured reports whether a panel is configured (not whether it is reachable).
func (c *Control) Configured() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.settings != nil
}

// Close drops the connection. The Control can be used again; the next call reconnects.
func (c *Control) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeLocked()
	return nil
}

func (c *Control) closeLocked() {
	if c.closer != nil {
		_ = c.closer.Close()
	}
	c.drv, c.closer = nil, nil
}

func (c *Control) connectLocked(ctx context.Context) error {
	if c.drv != nil {
		return nil
	}
	opts := append(append([]panels.Option(nil), c.opts...), panels.WithExtraPorts(c.extra))
	// The connection outlives the call that opened it: a LAN port redials with the context it was opened with.
	drv, closer, err := c.open(context.WithoutCancel(ctx), c.cfg, c.sleep, opts...)
	if err != nil {
		return err
	}
	c.drv, c.closer = drv, closer
	return nil
}

// driver returns the connected driver, connecting first if needed.
func (c *Control) driver(ctx context.Context) (panels.Driver, error) {
	if c.settings == nil {
		return nil, ErrNoPanel
	}
	if err := c.connectLocked(ctx); err != nil {
		return nil, err
	}
	return c.drv, nil
}

// drop forgets a connection after an error that can mean it is gone, so the next call opens it again.
func (c *Control) drop(err error) {
	if errors.Is(err, panels.ErrPortFailed) {
		c.closeLocked()
	}
}

// Status asks the panel for its state.
func (c *Control) Status(ctx context.Context) (panels.State, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d, err := c.driver(ctx)
	if err != nil {
		return panels.State{}, err
	}
	st, err := d.Query(ctx)
	c.drop(err)
	return st, err
}

// Do runs one panel command. The commands are the Panels profile command names that set something: powerOn and
// powerOff (no value), input (the input's name, such as hdmi1, or its numeric code), brightness and volume (0 to
// 100) and mute (1 or 0, on or off). A command the profile or the panel cannot do wraps panels.ErrUnsupported;
// a value the command does not take wraps ErrBadValue.
func (c *Control) Do(ctx context.Context, command, value string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	d, err := c.driver(ctx)
	if err != nil {
		return err
	}
	err = c.run(ctx, d, command, value)
	c.drop(err)
	return err
}

func (c *Control) run(ctx context.Context, d panels.Driver, command, value string) error {
	switch command {
	case "powerOn", "powerOff":
		if value != "" {
			return fmt.Errorf("%w: %s takes no value", ErrBadValue, command)
		}
		return d.SetPower(ctx, command == "powerOn")
	case "input":
		name, err := c.inputName(value)
		if err != nil {
			return err
		}
		return d.SetInput(ctx, name)
	case "brightness", "volume":
		n, err := strconv.Atoi(value)
		if err != nil || n < 0 || n > 100 {
			return fmt.Errorf("%w: %s takes 0 to 100", ErrBadValue, command)
		}
		if command == "brightness" {
			return d.SetBrightness(ctx, n)
		}
		return d.SetVolume(ctx, n)
	case "mute":
		switch strings.ToLower(value) {
		case "1", "on", "true":
			return d.SetMute(ctx, true)
		case "0", "off", "false":
			return d.SetMute(ctx, false)
		}
		return fmt.Errorf("%w: mute takes 1 or 0", ErrBadValue)
	}
	return fmt.Errorf("%w: %q is not a panel command", panels.ErrUnsupported, command)
}

// inputName turns a command value into one of the profile's input names. A number is the input's code.
func (c *Control) inputName(value string) (string, error) {
	if value == "" {
		return "", fmt.Errorf("%w: input needs the input's name", ErrBadValue)
	}
	if _, ok := c.prof.Inputs[value]; ok {
		return value, nil
	}
	if n, err := strconv.Atoi(value); err == nil {
		var found []string
		for name, code := range c.prof.Inputs {
			if code == n {
				found = append(found, name)
			}
		}
		if len(found) > 0 {
			// Several names can share a code; the alphabetically first keeps the answer stable.
			best := found[0]
			for _, f := range found[1:] {
				if f < best {
					best = f
				}
			}
			return best, nil
		}
	}
	return "", fmt.Errorf("%w: %q is not an input of this panel", panels.ErrUnsupported, value)
}
