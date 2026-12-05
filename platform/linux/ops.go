// SPDX-License-Identifier: Apache-2.0

package linux

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"withmestra.com/agent/device"
	"withmestra.com/agent/state"
	"withmestra.com/panels"
)

// PanelPower is the display panel, when one is configured: display power goes to the panel instead of the
// computer's own output. panelctl.Control implements it.
type PanelPower interface {
	Configured() bool
	Status(ctx context.Context) (panels.State, error)
	Do(ctx context.Context, command, value string) error
}

// OpsConfig configures the machine operations. Every field has a working default.
type OpsConfig struct {
	// State is the agent's state directory; the screenshot reads the browser's DevTools port from it.
	State *state.Dir
	// Runner runs the system's tools. Default ExecRunner.
	Runner Runner
	// LookPath finds a program on the path. Default exec.LookPath.
	LookPath func(name string) (string, error)
	// LookupUID returns the numeric id of a user. Default: the system's user database.
	LookupUID func(name string) (string, error)
	// Panel is the display panel control; nil when there is none.
	Panel PanelPower
	// KioskUser is the account the browser runs as; the volume and display commands run in its session.
	// Default KioskUser.
	KioskUser string
	// WaylandDisplay is the kiosk compositor's socket name. Default wayland-0.
	WaylandDisplay string
	// DeviceID returns the device's id for Info; nil leaves it out.
	DeviceID func() string
	// AgentVersion is reported in Info.
	AgentVersion string
	// Hostname returns the host name. Default os.Hostname.
	Hostname func() (string, error)
	// ScreenshotTimeout bounds a screenshot. Default 15 seconds.
	ScreenshotTimeout time.Duration
}

type ops struct {
	cfg OpsConfig
	dt  *devTools
}

// NewOps returns the Linux implementation of device.Ops.
func NewOps(cfg OpsConfig) device.Ops {
	if cfg.Runner == nil {
		cfg.Runner = ExecRunner
	}
	if cfg.LookPath == nil {
		cfg.LookPath = lookPath
	}
	if cfg.LookupUID == nil {
		cfg.LookupUID = func(name string) (string, error) {
			u, err := user.Lookup(name)
			if err != nil {
				return "", err
			}
			return u.Uid, nil
		}
	}
	if cfg.KioskUser == "" {
		cfg.KioskUser = KioskUser
	}
	if cfg.WaylandDisplay == "" {
		cfg.WaylandDisplay = "wayland-0"
	}
	if cfg.Hostname == nil {
		cfg.Hostname = os.Hostname
	}
	if cfg.ScreenshotTimeout <= 0 {
		cfg.ScreenshotTimeout = 15 * time.Second
	}
	o := &ops{cfg: cfg}
	o.dt = newDevTools(func() (string, error) {
		if cfg.State == nil {
			return "", errors.New("linux: no state directory")
		}
		return devToolsAddr(cfg.State)
	})
	return o
}

func (o *ops) Info() device.Info {
	host, _ := o.cfg.Hostname()
	info := device.Info{Hostname: host, Platform: runtime.GOOS + "-" + runtime.GOARCH, AgentVersion: o.cfg.AgentVersion}
	if o.cfg.DeviceID != nil {
		info.DeviceID = o.cfg.DeviceID()
	}
	return info
}

func (o *ops) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := o.cfg.Runner(ctx, name, args...)
	if err != nil {
		return out, fmt.Errorf("linux: %s: %w%s", name, err, outputSuffix(out))
	}
	return out, nil
}

// asKiosk runs a program in the kiosk user's session: as that user, with the runtime directory its audio server
// and compositor use.
func (o *ops) asKiosk(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	uid, err := o.cfg.LookupUID(o.cfg.KioskUser)
	if err != nil {
		return nil, fmt.Errorf("linux: the kiosk user %q: %w", o.cfg.KioskUser, err)
	}
	full := []string{"-u", o.cfg.KioskUser, "--", "env", "XDG_RUNTIME_DIR=/run/user/" + uid}
	full = append(full, env...)
	full = append(full, name)
	full = append(full, args...)
	return o.run(ctx, "runuser", full...)
}

func (o *ops) Reboot(ctx context.Context) error {
	_, err := o.run(ctx, "systemctl", "reboot")
	return err
}

func (o *ops) Screenshot(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, o.cfg.ScreenshotTimeout)
	defer cancel()
	return o.dt.screenshot(ctx)
}

const defaultSink = "@DEFAULT_AUDIO_SINK@"

var (
	wpctlVolume  = regexp.MustCompile(`Volume:\s*([0-9]*\.?[0-9]+)`)
	amixerVolume = regexp.MustCompile(`\[(\d{1,3})%\]`)
)

func (o *ops) has(name string) bool {
	_, err := o.cfg.LookPath(name)
	return err == nil
}

func (o *ops) Volume(ctx context.Context) (int, error) {
	switch {
	case o.has("wpctl"):
		out, err := o.asKiosk(ctx, nil, "wpctl", "get-volume", defaultSink)
		if err != nil {
			return 0, err
		}
		m := wpctlVolume.FindSubmatch(out)
		if m == nil {
			return 0, fmt.Errorf("linux: wpctl printed no volume: %q", strings.TrimSpace(string(out)))
		}
		f, err := strconv.ParseFloat(string(m[1]), 64)
		if err != nil {
			return 0, err
		}
		return min(100, int(math.Round(f*100))), nil
	case o.has("amixer"):
		out, err := o.asKiosk(ctx, nil, "amixer", "-M", "sget", "Master")
		if err != nil {
			return 0, err
		}
		m := amixerVolume.FindSubmatch(out)
		if m == nil {
			return 0, fmt.Errorf("linux: amixer printed no volume: %q", strings.TrimSpace(string(out)))
		}
		n, _ := strconv.Atoi(string(m[1]))
		return min(100, n), nil
	}
	return 0, device.ErrUnsupported
}

func (o *ops) SetVolume(ctx context.Context, level int) error {
	if level < 0 || level > 100 {
		return fmt.Errorf("linux: volume %d is not from 0 to 100", level)
	}
	switch {
	case o.has("wpctl"):
		_, err := o.asKiosk(ctx, nil, "wpctl", "set-volume", defaultSink, strconv.Itoa(level)+"%")
		return err
	case o.has("amixer"):
		_, err := o.asKiosk(ctx, nil, "amixer", "-M", "sset", "Master", strconv.Itoa(level)+"%")
		return err
	}
	return device.ErrUnsupported
}

// output is one of the compositor's outputs, in the order wlr-randr prints them, and whether it is enabled.
type output struct {
	name    string
	enabled bool
}

var enabledLine = regexp.MustCompile(`(?m)^\s+Enabled:\s*(yes|no)\s*$`)

func parseOutputs(text string) []output {
	var outs []output
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' { // an output starts at the left edge: "HDMI-A-1 "Make Model""
			outs = append(outs, output{name: strings.Fields(line)[0]})
			continue
		}
		if m := enabledLine.FindStringSubmatch(line); m != nil && len(outs) > 0 {
			outs[len(outs)-1].enabled = m[1] == "yes"
		}
	}
	return outs
}

func (o *ops) firstOutput(ctx context.Context) (output, error) {
	if !o.has("wlr-randr") {
		return output{}, device.ErrUnsupported
	}
	out, err := o.asKiosk(ctx, []string{"WAYLAND_DISPLAY=" + o.cfg.WaylandDisplay}, "wlr-randr")
	if err != nil {
		return output{}, err
	}
	outs := parseOutputs(string(out))
	if len(outs) == 0 {
		return output{}, errors.New("linux: wlr-randr lists no outputs")
	}
	return outs[0], nil
}

func (o *ops) panel() bool { return o.cfg.Panel != nil && o.cfg.Panel.Configured() }

func (o *ops) DisplayPower(ctx context.Context) (bool, error) {
	if o.panel() {
		st, err := o.cfg.Panel.Status(ctx)
		if err != nil {
			return false, err
		}
		switch st.Power {
		case "on", "turning_on":
			return true, nil
		case "off":
			return false, nil
		}
		return false, fmt.Errorf("linux: the panel's power state is %q", st.Power)
	}
	out, err := o.firstOutput(ctx)
	return out.enabled, err
}

func (o *ops) SetDisplayPower(ctx context.Context, on bool) error {
	if o.panel() {
		if on {
			return o.cfg.Panel.Do(ctx, "powerOn", "")
		}
		return o.cfg.Panel.Do(ctx, "powerOff", "")
	}
	out, err := o.firstOutput(ctx)
	if err != nil {
		return err
	}
	flag := "--off"
	if on {
		flag = "--on"
	}
	_, err = o.asKiosk(ctx, []string{"WAYLAND_DISPLAY=" + o.cfg.WaylandDisplay}, "wlr-randr", "--output", out.name, flag)
	return err
}

func lookPath(name string) (string, error) { return exec.LookPath(name) }
