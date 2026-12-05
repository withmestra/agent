// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"withmestra.com/agent/agent"
	"withmestra.com/agent/device"
	"withmestra.com/agent/localapi"
	"withmestra.com/agent/panelctl"
	"withmestra.com/agent/state"
)

// Headless mode runs the real agent loop with no display, no browser and no machine control, on any system. It
// is for testing a server against the real agent: the agent pairs, fetches its config, runs its heartbeat and
// commands and talks to the server exactly as it does on a screen, and says on standard output what a screen
// would show:
//
//	Pairing code: <code>     each time the agent starts pairing
//	Showing: <url>           each page the browser would be pointed at
//
// The machine operations are in memory (headlessOps), the browser is a stand-in that is always alive, and there
// is no self-update. The state directory, the local device API and the log file are real.

// takeHeadless removes the --headless flag from the arguments of run, reporting whether it was there. It accepts
// --headless, -headless and --headless=true|false.
func takeHeadless(args []string) (rest []string, headless bool, err error) {
	for i, a := range args {
		if a == "--" { // what follows is not a flag
			rest = append(rest, args[i:]...)
			break
		}
		name, val, hasVal := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if name != "headless" || !strings.HasPrefix(a, "-") {
			rest = append(rest, a)
			continue
		}
		headless = true
		if hasVal {
			if headless, err = strconv.ParseBool(val); err != nil {
				return nil, false, fmt.Errorf("invalid value %q for --headless", val)
			}
		}
	}
	return rest, headless, nil
}

// runCommand is the run command. Without --headless it needs Linux (goos is the system it runs on); with it,
// any system will do.
func runCommand(ctx context.Context, args []string, stdout, stderr io.Writer, goos string) int {
	rest, headless, err := takeHeadless(args)
	if err != nil {
		fmt.Fprintf(stderr, "mestra-agent: %v\n", err)
		return 2
	}
	if headless {
		if !stateGiven(rest) {
			fmt.Fprintf(stderr, "mestra-agent: --headless needs --state DIR, a directory other than %s, so a test never uses a real device's identity\n", defaultStateDir)
			return 2
		}
		out := &syncWriter{w: stdout}
		return runRun(ctx, rest, out, stderr, headlessEnv(out))
	}
	if goos != "linux" {
		fmt.Fprintln(stderr, "mestra-agent: run is only available on Linux (use --headless to test a server on this system)")
		return 2
	}
	return runRun(ctx, rest, stdout, stderr, linuxEnv())
}

// stateGiven reports whether the arguments of run name a state directory other than the default. Arguments that
// do not parse are left for run to report.
func stateGiven(args []string) bool {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.String("server", "", "")
	dir := fs.String("state", defaultStateDir, "")
	if fs.Parse(args) != nil {
		return true
	}
	given := false
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == "state" })
	return given && filepath.Clean(*dir) != filepath.Clean(defaultStateDir)
}

// syncWriter makes writes from several goroutines (the pairing loop and the kiosk) whole lines.
type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

// headlessEnv is the environment of a headless run. out receives the "Showing:" lines.
func headlessEnv(out io.Writer) runEnv {
	return runEnv{
		sleep: agent.RealSleep,
		now:   time.Now,
		newOps: func(_ *state.Dir, _ *panelctl.Control, deviceID func() string) device.Ops {
			return newHeadlessOps(deviceID)
		},
		newKiosk: func(*state.Dir, *localapi.Server) agent.Kiosk { return &headlessKiosk{out: out} },
		// No newUpdater: no release keys are compiled in, so there is nothing to trust an update with.
	}
}

// headlessOps are the machine operations of a headless run: in memory. Volume and display power are kept (the
// embedded Fake records every call), a reboot is recorded and reported done, and a screenshot is a small PNG made
// in code.
type headlessOps struct {
	*device.Fake
	deviceID func() string
	hostname string
}

func newHeadlessOps(deviceID func() string) *headlessOps {
	f := device.NewFake()
	f.Screen = headlessScreenshot()
	host, _ := os.Hostname()
	return &headlessOps{Fake: f, deviceID: deviceID, hostname: host}
}

func (o *headlessOps) Info() device.Info {
	return device.Info{DeviceID: o.deviceID(), Hostname: o.hostname, Platform: runtime.GOOS + "-" + runtime.GOARCH,
		AgentVersion: agent.Version}
}

// headlessScreenshot is the 64 by 36 picture a headless device answers a screenshot with: a dark field with a
// lighter frame.
func headlessScreenshot() []byte {
	const w, h = 64, 36
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	bg, edge := color.RGBA{0x14, 0x16, 0x1c, 0xff}, color.RGBA{0x8a, 0x93, 0xa6, 0xff}
	for y := range h {
		for x := range w {
			if x == 0 || y == 0 || x == w-1 || y == h-1 {
				img.SetRGBA(x, y, edge)
			} else {
				img.SetRGBA(x, y, bg)
			}
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		panic(err) // encoding an in-memory image cannot fail
	}
	return b.Bytes()
}

// headlessKiosk stands in for the browser: it says what it would show and is always alive.
type headlessKiosk struct {
	out  io.Writer
	mu   sync.Mutex
	want string
}

func (k *headlessKiosk) Show(_ context.Context, page string) error {
	k.mu.Lock()
	k.want = page
	k.mu.Unlock()
	_, err := fmt.Fprintf(k.out, "Showing: %s\n", page)
	return err
}

// Restart shows the page again, which is what restarting the browser does.
func (k *headlessKiosk) Restart(ctx context.Context) error {
	k.mu.Lock()
	page := k.want
	k.mu.Unlock()
	if page == "" {
		return nil
	}
	return k.Show(ctx, page)
}

func (k *headlessKiosk) Alive(context.Context) (bool, error) { return true, nil }
func (k *headlessKiosk) Stop(context.Context) error          { return nil }

// ResetProfile forgets the page: there is no profile to empty.
func (k *headlessKiosk) ResetProfile(context.Context) error {
	k.mu.Lock()
	k.want = ""
	k.mu.Unlock()
	return nil
}
