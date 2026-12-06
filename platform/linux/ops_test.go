// SPDX-License-Identifier: Apache-2.0

//go:build !windows

// The Linux kiosk: systemd units, Chromium policy files and unix file modes. It runs only on Linux (README,
// Platforms); macOS still runs these tests.

package linux

import (
	"context"
	"errors"
	"os/exec"
	"reflect"
	"slices"
	"testing"

	"withmestra.com/agent/device"
	"withmestra.com/panels"
)

func has(names ...string) func(string) (string, error) {
	return func(name string) (string, error) {
		for _, n := range names {
			if n == name {
				return "/usr/bin/" + name, nil
			}
		}
		return "", &exec.Error{Name: name, Err: exec.ErrNotFound}
	}
}

func uid(string) (string, error) { return "1001", nil }

// fakePanel is a display panel.
type fakePanel struct {
	configured bool
	state      panels.State
	err        error
	did        [][2]string
}

func (p *fakePanel) Configured() bool { return p.configured }
func (p *fakePanel) Status(context.Context) (panels.State, error) {
	return p.state, p.err
}
func (p *fakePanel) Do(_ context.Context, c, v string) error {
	p.did = append(p.did, [2]string{c, v})
	return p.err
}

func opsWith(cfg OpsConfig) (device.Ops, *fakeRunner) {
	r := &fakeRunner{}
	cfg.Runner = r.run
	if cfg.LookupUID == nil {
		cfg.LookupUID = uid
	}
	return NewOps(cfg), r
}

func TestRebootUsesSystemctl(t *testing.T) {
	t.Parallel()
	o, r := opsWith(OpsConfig{})
	if err := o.Reboot(t.Context()); err != nil {
		t.Fatal(err)
	}
	if want := []string{"systemctl reboot"}; !reflect.DeepEqual(r.all(), want) {
		t.Fatalf("commands %q", r.all())
	}
	r.answer = func(call) ([]byte, error) { return []byte("Access denied\n"), errors.New("exit status 1") }
	if err := o.Reboot(t.Context()); err == nil {
		t.Fatal("a failed reboot is an error")
	}
}

func TestInfo(t *testing.T) {
	t.Parallel()
	o, _ := opsWith(OpsConfig{Hostname: func() (string, error) { return "lobby", nil }, DeviceID: func() string { return "dev-7" }, AgentVersion: "1.2.3"})
	got := o.Info()
	if got.Hostname != "lobby" || got.DeviceID != "dev-7" || got.AgentVersion != "1.2.3" || got.Platform == "" {
		t.Fatalf("Info = %+v", got)
	}
}

func TestVolumeUsesWpctlInTheKioskUsersSession(t *testing.T) {
	t.Parallel()
	o, r := opsWith(OpsConfig{LookPath: has("wpctl", "amixer")})
	r.answer = func(c call) ([]byte, error) {
		if c.Args[len(c.Args)-2] == "get-volume" {
			return []byte("Volume: 0.45\n"), nil
		}
		return nil, nil
	}
	if err := o.SetVolume(t.Context(), 30); err != nil {
		t.Fatal(err)
	}
	got, err := o.Volume(t.Context())
	if err != nil || got != 45 {
		t.Fatalf("Volume = %d, %v", got, err)
	}
	pre := "runuser -u mestra-kiosk -- env XDG_RUNTIME_DIR=/run/user/1001 wpctl "
	want := []string{pre + "set-volume @DEFAULT_AUDIO_SINK@ 30%", pre + "get-volume @DEFAULT_AUDIO_SINK@"}
	if !reflect.DeepEqual(r.all(), want) {
		t.Fatalf("commands\n got %q\nwant %q", r.all(), want)
	}
}

func TestVolumeReadingFormats(t *testing.T) {
	t.Parallel()
	for out, want := range map[string]int{
		"Volume: 0.45":         45,
		"Volume: 1.00":         100,
		"Volume: 0.00 [MUTED]": 0,
		"Volume: 1.20":         100, // wpctl allows over 100%
		"Volume: 0.455":        46,
	} {
		o, r := opsWith(OpsConfig{LookPath: has("wpctl")})
		r.answer = func(call) ([]byte, error) { return []byte(out + "\n"), nil }
		if got, err := o.Volume(t.Context()); err != nil || got != want {
			t.Errorf("%q: %d, %v; want %d", out, got, err, want)
		}
	}
	o, r := opsWith(OpsConfig{LookPath: has("wpctl")})
	r.answer = func(call) ([]byte, error) { return []byte("no sound server\n"), nil }
	if _, err := o.Volume(t.Context()); err == nil {
		t.Error("unparsable output must be an error")
	}
	o, r = opsWith(OpsConfig{LookPath: has("wpctl"), LookupUID: func(string) (string, error) { return "", errors.New("unknown user") }})
	if err := o.SetVolume(t.Context(), 10); err == nil || len(r.all()) != 0 {
		t.Errorf("without the kiosk user nothing may run: %v %q", err, r.all())
	}
}

func TestVolumeFallsBackToAmixer(t *testing.T) {
	t.Parallel()
	o, r := opsWith(OpsConfig{LookPath: has("amixer")})
	r.answer = func(c call) ([]byte, error) {
		if slices.Contains(c.Args, "sget") {
			return []byte("Simple mixer control 'Master',0\n  Front Left: Playback 30 [60%] [on]\n  Front Right: Playback 30 [60%] [on]\n"), nil
		}
		return nil, nil
	}
	if err := o.SetVolume(t.Context(), 75); err != nil {
		t.Fatal(err)
	}
	got, err := o.Volume(t.Context())
	if err != nil || got != 60 {
		t.Fatalf("Volume = %d, %v", got, err)
	}
	// amixer runs as the kiosk user too, so it reaches the same sound setup as the browser.
	pre := "runuser -u mestra-kiosk -- env XDG_RUNTIME_DIR=/run/user/1001 "
	want := []string{pre + "amixer -M sset Master 75%", pre + "amixer -M sget Master"}
	if !reflect.DeepEqual(r.all(), want) {
		t.Fatalf("commands %q, want %q", r.all(), want)
	}
}

func TestVolumeUnsupportedWithoutAMixer(t *testing.T) {
	t.Parallel()
	o, r := opsWith(OpsConfig{LookPath: has()})
	if err := o.SetVolume(t.Context(), 10); !errors.Is(err, device.ErrUnsupported) {
		t.Fatalf("SetVolume: %v", err)
	}
	if _, err := o.Volume(t.Context()); !errors.Is(err, device.ErrUnsupported) {
		t.Fatalf("Volume: %v", err)
	}
	if len(r.all()) != 0 {
		t.Fatalf("ran %q", r.all())
	}
	for _, bad := range []int{-1, 101} {
		o, _ := opsWith(OpsConfig{LookPath: has("wpctl")})
		if err := o.SetVolume(t.Context(), bad); err == nil {
			t.Errorf("volume %d accepted", bad)
		}
	}
}

const randrOutput = `HDMI-A-1 "Acme Display 55 (HDMI-A-1)"
  Make: Acme
  Enabled: yes
  Modes:
    1920x1080 px, 60.000000 Hz (preferred, current)
DP-2 "Other"
  Enabled: no
`

func TestDisplayPowerUsesPanelWhenConfigured(t *testing.T) {
	t.Parallel()
	p := &fakePanel{configured: true, state: panels.State{Power: "on"}}
	o, r := opsWith(OpsConfig{Panel: p, LookPath: has("wlr-randr")})
	if err := o.SetDisplayPower(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if err := o.SetDisplayPower(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if want := [][2]string{{"powerOff", ""}, {"powerOn", ""}}; !reflect.DeepEqual(p.did, want) {
		t.Fatalf("panel got %q", p.did)
	}
	for state, want := range map[string]bool{"on": true, "turning_on": true, "off": false} {
		p.state.Power = state
		if got, err := o.DisplayPower(t.Context()); err != nil || got != want {
			t.Errorf("panel %s: %v, %v", state, got, err)
		}
	}
	p.state.Power = "unknown"
	if _, err := o.DisplayPower(t.Context()); err == nil {
		t.Error("unknown panel state must be an error")
	}
	p.err = errors.New("panel did not answer")
	if err := o.SetDisplayPower(t.Context(), true); err == nil {
		t.Error("panel error lost")
	}
	if len(r.all()) != 0 {
		t.Fatalf("the computer's own output was touched: %q", r.all())
	}
}

func TestDisplayPowerFallsBackToTheFirstOutput(t *testing.T) {
	t.Parallel()
	for name, panel := range map[string]PanelPower{"no panel": nil, "unconfigured panel": &fakePanel{}} {
		o, r := opsWith(OpsConfig{Panel: panel, LookPath: has("wlr-randr")})
		r.answer = func(c call) ([]byte, error) {
			if c.Args[len(c.Args)-1] == "wlr-randr" {
				return []byte(randrOutput), nil
			}
			return nil, nil
		}
		on, err := o.DisplayPower(t.Context())
		if err != nil || !on {
			t.Fatalf("%s: DisplayPower = %v, %v", name, on, err)
		}
		if err := o.SetDisplayPower(t.Context(), false); err != nil {
			t.Fatal(err)
		}
		if err := o.SetDisplayPower(t.Context(), true); err != nil {
			t.Fatal(err)
		}
		pre := "runuser -u mestra-kiosk -- env XDG_RUNTIME_DIR=/run/user/1001 WAYLAND_DISPLAY=wayland-0 wlr-randr"
		want := []string{pre, pre, pre + " --output HDMI-A-1 --off", pre, pre + " --output HDMI-A-1 --on"}
		if !reflect.DeepEqual(r.all(), want) {
			t.Fatalf("%s: commands\n got %q\nwant %q", name, r.all(), want)
		}
	}
}

func TestDisplayPowerReadsDisabledOutput(t *testing.T) {
	t.Parallel()
	o, r := opsWith(OpsConfig{LookPath: has("wlr-randr")})
	r.answer = func(call) ([]byte, error) {
		return []byte("DP-2 \"Other\"\n  Enabled: no\nHDMI-A-1 \"x\"\n  Enabled: yes\n"), nil
	}
	if on, err := o.DisplayPower(t.Context()); err != nil || on {
		t.Fatalf("DisplayPower = %v, %v; the first output is off", on, err)
	}
	r.answer = func(call) ([]byte, error) { return []byte("\n"), nil }
	if _, err := o.DisplayPower(t.Context()); err == nil {
		t.Fatal("no outputs must be an error")
	}
}

func TestDisplayPowerUnsupportedWithoutWlrRandr(t *testing.T) {
	t.Parallel()
	o, r := opsWith(OpsConfig{LookPath: has()})
	if err := o.SetDisplayPower(t.Context(), false); !errors.Is(err, device.ErrUnsupported) {
		t.Fatalf("SetDisplayPower: %v", err)
	}
	if _, err := o.DisplayPower(t.Context()); !errors.Is(err, device.ErrUnsupported) {
		t.Fatalf("DisplayPower: %v", err)
	}
	if len(r.all()) != 0 {
		t.Fatalf("ran %q", r.all())
	}
}
