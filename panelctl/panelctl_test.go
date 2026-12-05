// SPDX-License-Identifier: Apache-2.0

package panelctl

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"withmestra.com/agent/localapi"
	"withmestra.com/agent/protocol"
	"withmestra.com/panels"
	"withmestra.com/panels/fakepanel"
	"withmestra.com/panels/profile"
)

func lan(host string) protocol.PanelSettings {
	return protocol.PanelSettings{ProfileID: "samsung-mdc", Transport: "lan", Host: host, SetID: 0}
}

func noSleep(context.Context, time.Duration) error { return nil }

// rig is a Control whose connections go to one simulated panel.
type rig struct {
	c      *Control
	panel  *fakepanel.Panel
	opened atomic.Int32
	closed atomic.Int32
	fail   atomic.Bool
}

type countCloser struct{ n *atomic.Int32 }

func (c countCloser) Close() error { c.n.Add(1); return nil }

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{panel: &fakepanel.Panel{Model: "samsung-mdc", SetID: 0, Power: true, Input: "hdmi1", Brightness: 40, Volume: 10}}
	r.c = NewIdle()
	r.c.SetOpener(func(_ context.Context, cfg panels.Config, sleep panels.Sleeper, _ ...panels.Option) (panels.Driver, io.Closer, error) {
		if r.fail.Load() {
			return nil, nil, panels.ErrPortFailed
		}
		r.opened.Add(1)
		return panels.NewProfileDriver(r.panel.Port(), cfg.Profile, cfg.SetID, sleep), countCloser{&r.closed}, nil
	}, noSleep)
	if err := r.c.Reconfigure(ptr(lan("192.168.1.20:1515"))); err != nil {
		t.Fatal(err)
	}
	return r
}

func ptr[T any](v T) *T { return &v }

func TestCommandsReachThePanel(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ctx := context.Background()

	if err := r.c.Do(ctx, "powerOff", ""); err != nil {
		t.Fatal(err)
	}
	if on, _, _, _, _ := r.panel.State(); on {
		t.Fatal("panel still on after powerOff")
	}
	if err := r.c.Do(ctx, "powerOn", ""); err != nil {
		t.Fatal(err)
	}
	if on, _, _, _, _ := r.panel.State(); !on {
		t.Fatal("panel off after powerOn")
	}
	if err := r.c.Do(ctx, "input", "hdmi2"); err != nil {
		t.Fatal(err)
	}
	if _, in, _, _, _ := r.panel.State(); in != "hdmi2" {
		t.Fatalf("input = %q", in)
	}
	// A numeric value is the input's code.
	prof, _ := profile.Builtin("samsung-mdc")
	if err := r.c.Do(ctx, "input", itoa(prof.Inputs["hdmi1"])); err != nil {
		t.Fatal(err)
	}
	if _, in, _, _, _ := r.panel.State(); in != "hdmi1" {
		t.Fatalf("input by code = %q", in)
	}
	if err := r.c.Do(ctx, "brightness", "75"); err != nil {
		t.Fatal(err)
	}
	if _, _, b, _, _ := r.panel.State(); b != 75 {
		t.Fatalf("brightness = %d", b)
	}
	if err := r.c.Do(ctx, "volume", "20"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, v, _ := r.panel.State(); v != 20 {
		t.Fatalf("volume = %d", v)
	}
	if err := r.c.Do(ctx, "mute", "on"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, m := r.panel.State(); !m {
		t.Fatal("not muted")
	}

	st, err := r.c.Status(ctx)
	if err != nil || st.Power != "on" || st.Input != "hdmi1" {
		t.Fatalf("Status = %+v, %v", st, err)
	}
	if r.opened.Load() != 1 {
		t.Fatalf("opened %d times, want one connection kept", r.opened.Load())
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestBadCommandsAndValues(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ctx := context.Background()
	for _, tc := range []struct {
		cmd, val string
		want     error
	}{
		{"selfDestruct", "", panels.ErrUnsupported},
		{"powerOn", "1", ErrBadValue},
		{"input", "", ErrBadValue},
		{"input", "scart", panels.ErrUnsupported},
		{"input", "9999", panels.ErrUnsupported},
		{"brightness", "101", ErrBadValue},
		{"brightness", "x", ErrBadValue},
		{"volume", "-1", ErrBadValue},
		{"mute", "maybe", ErrBadValue},
	} {
		if err := r.c.Do(ctx, tc.cmd, tc.val); !errors.Is(err, tc.want) {
			t.Errorf("Do(%q, %q) = %v, want %v", tc.cmd, tc.val, err, tc.want)
		}
	}
}

func TestNoPanel(t *testing.T) {
	t.Parallel()
	c := NewIdle()
	if c.Configured() {
		t.Fatal("idle Control is configured")
	}
	if _, err := c.Status(context.Background()); !errors.Is(err, ErrNoPanel) {
		t.Fatalf("Status = %v", err)
	}
	if err := c.Do(context.Background(), "powerOn", ""); !errors.Is(err, ErrNoPanel) {
		t.Fatalf("Do = %v", err)
	}
}

func TestReconfigure(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ctx := context.Background()
	if err := r.c.Do(ctx, "powerOn", ""); err != nil {
		t.Fatal(err)
	}
	// The same settings keep the connection.
	if err := r.c.Reconfigure(ptr(lan("192.168.1.20:1515"))); err != nil {
		t.Fatal(err)
	}
	if r.opened.Load() != 1 || r.closed.Load() != 0 {
		t.Fatalf("opened %d closed %d after identical settings", r.opened.Load(), r.closed.Load())
	}
	// New settings reconnect.
	if err := r.c.Reconfigure(ptr(lan("192.168.1.21:1515"))); err != nil {
		t.Fatal(err)
	}
	if r.opened.Load() != 2 || r.closed.Load() != 1 {
		t.Fatalf("opened %d closed %d after new settings", r.opened.Load(), r.closed.Load())
	}
	// Settings that do not validate are refused and the old panel stays.
	if err := r.c.Reconfigure(ptr(lan("127.0.0.1:1515"))); err == nil {
		t.Fatal("loopback host accepted")
	}
	if err := r.c.Do(ctx, "powerOn", ""); err != nil {
		t.Fatalf("old panel stopped working: %v", err)
	}
	// nil removes the panel.
	if err := r.c.Reconfigure(nil); err != nil {
		t.Fatal(err)
	}
	if r.c.Configured() || r.closed.Load() != 2 {
		t.Fatalf("Configured = %v, closed %d", r.c.Configured(), r.closed.Load())
	}
	if err := r.c.Do(ctx, "powerOn", ""); !errors.Is(err, ErrNoPanel) {
		t.Fatalf("Do after removal = %v", err)
	}
}

func TestReconnectsAfterAFailedOpenAndAFailedPort(t *testing.T) {
	t.Parallel()
	r := &rig{panel: &fakepanel.Panel{Model: "samsung-mdc", Power: true, Input: "hdmi1"}}
	r.c = NewIdle()
	var failNext atomic.Bool
	r.c.SetOpener(func(_ context.Context, cfg panels.Config, sleep panels.Sleeper, _ ...panels.Option) (panels.Driver, io.Closer, error) {
		if r.fail.Load() {
			return nil, nil, panels.ErrPortFailed
		}
		r.opened.Add(1)
		drv := panels.NewProfileDriver(r.panel.Port(), cfg.Profile, cfg.SetID, sleep)
		if failNext.Swap(false) {
			return failingDriver{drv}, countCloser{&r.closed}, nil
		}
		return drv, countCloser{&r.closed}, nil
	}, noSleep)
	r.fail.Store(true)
	// The panel is not there when the settings arrive: Reconfigure still succeeds.
	if err := r.c.Reconfigure(ptr(lan("192.168.1.20:1515"))); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := r.c.Do(ctx, "powerOn", ""); !errors.Is(err, panels.ErrPortFailed) {
		t.Fatalf("Do while down = %v", err)
	}
	r.fail.Store(false)
	if err := r.c.Do(ctx, "powerOn", ""); err != nil {
		t.Fatalf("Do after it came back: %v", err)
	}
	// A port that fails in use is dropped and opened again by the next call.
	r.c.mu.Lock()
	r.c.closeLocked()
	r.c.mu.Unlock()
	failNext.Store(true)
	if _, err := r.c.Status(ctx); !errors.Is(err, panels.ErrPortFailed) {
		t.Fatalf("Status on a failed port = %v", err)
	}
	before := r.opened.Load()
	if _, err := r.c.Status(ctx); err != nil {
		t.Fatalf("Status after reconnect: %v", err)
	}
	if r.opened.Load() != before+1 {
		t.Fatalf("opened %d, want %d", r.opened.Load(), before+1)
	}
}

type failingDriver struct{ panels.Driver }

func (failingDriver) Query(context.Context) (panels.State, error) {
	return panels.State{}, panels.ErrPortFailed
}

func TestNewChecksSettingsBeforeOpening(t *testing.T) {
	t.Parallel()
	for name, s := range map[string]protocol.PanelSettings{
		"loopback":    lan("127.0.0.1:1515"),
		"a name":      lan("panel.local:1515"),
		"no profile":  {Transport: "lan", Host: "192.168.1.20:1515"},
		"wrong port":  lan("192.168.1.20:80"),
		"bad profile": {ProfileID: "nope", Transport: "lan", Host: "192.168.1.20:1515"},
	} {
		if _, err := New(s); err == nil {
			t.Errorf("%s: New accepted %+v", name, s)
		}
	}
}

func TestLocalSubnetRuleAndExtraPorts(t *testing.T) {
	t.Parallel()
	here := panels.LocalNet{Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}}
	local := panels.WithLocalNet(func() (panels.LocalNet, error) { return here, nil })

	// New does not dial: the connection is made by the first call, so an address off the subnet shows up there.
	c, err := New(lan("10.9.9.9:1515"), local)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Status(context.Background()); !errors.Is(err, panels.ErrNotLocal) {
		t.Fatalf("Status off the subnet = %v, want ErrNotLocal", err)
	}

	// A profile whose control port is not a documented one needs the extra port from the settings.
	prof, _ := profile.Builtin("samsung-mdc")
	custom := prof
	custom.ID = "custom-samsung"
	custom.Transport.LAN = ptr(*prof.Transport.LAN)
	custom.Transport.LAN.Port = 4999
	raw, err := json.Marshal(custom)
	if err != nil {
		t.Fatal(err)
	}
	s := protocol.PanelSettings{Profile: raw, Transport: "lan", Host: "192.168.1.20:4999", SetID: 0}
	if _, err := New(s, local); err == nil {
		t.Fatal("an unknown control port was accepted without being approved")
	}
	s.ExtraPorts = []int{4999}
	if _, err := New(s, local); err != nil {
		t.Fatalf("approved extra port refused: %v", err)
	}
}

func TestSerialDevicePathOpensByPath(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("device paths are not used on Windows")
	}
	s := protocol.PanelSettings{ProfileID: "samsung-mdc", Transport: "serial", Port: "/dev/ttyUSB99", Baud: 9600, SetID: 0}
	c, err := New(s)
	if err != nil {
		t.Fatal(err)
	}
	// Opened by path, a port that is not there fails as a port; opened as a COM name it would be refused as
	// unsupported or as a bad config.
	if _, err := c.Status(context.Background()); !errors.Is(err, panels.ErrPortFailed) {
		t.Fatalf("Status = %v, want ErrPortFailed", err)
	}
}

func TestNoPanelErrorIsLocalapis(t *testing.T) {
	t.Parallel()
	if !errors.Is(ErrNoPanel, localapi.ErrNoPanel) {
		t.Fatal("panelctl.ErrNoPanel is not localapi.ErrNoPanel")
	}
}
