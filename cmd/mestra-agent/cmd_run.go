// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"sync/atomic"
	"time"

	"withmestra.com/agent/agent"
	"withmestra.com/agent/appbundle"
	"withmestra.com/agent/cache"
	"withmestra.com/agent/client"
	"withmestra.com/agent/device"
	"withmestra.com/agent/devicekey"
	"withmestra.com/agent/localapi"
	"withmestra.com/agent/panelctl"
	"withmestra.com/agent/platform/linux"
	"withmestra.com/agent/state"
	"withmestra.com/agent/store"
	"withmestra.com/agent/update"
)

// serverEnv names the environment variable that gives the server address when --server is not used.
const serverEnv = "MESTRA_AGENT_SERVER"

// runEnv is what run takes from the machine it runs on. The real one is for Linux; tests replace it.
type runEnv struct {
	sleep agent.Sleeper
	now   func() time.Time
	// watchEvery is the time between the watchdog's checks; zero is the agent's default.
	watchEvery time.Duration
	// newOps makes the machine operations. panel is the display panel control; deviceID returns the id the
	// device has at the moment.
	newOps func(d *state.Dir, panel *panelctl.Control, deviceID func() string) device.Ops
	// newKiosk makes the browser. srv is the local server, which serves the status page.
	newKiosk func(d *state.Dir, srv *localapi.Server) agent.Kiosk
	// newUpdater makes the self-updater for a paired device. Nil means no self-update.
	newUpdater func(c *client.Client, httpClient *http.Client) agent.Updater
}

// exitUpdated is the exit code of an agent that installed a new version: the service manager starts it again,
// and the launcher starts the new version.
const exitUpdated = 75

// realUpdater is the updater for a build installed in the versioned layout, trusting the release keys the
// build was made with. It is off (and says so in the status) for a build with no keys or another layout.
func realUpdater(c *client.Client, httpClient *http.Client) agent.Updater {
	keys, err := update.ParseKeys(update.CompiledKeys)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mestra-agent: %v; self-update is off\n", err)
		keys = nil
	}
	var root string
	if exe, err := os.Executable(); err == nil {
		root, _ = update.RootOf(exe)
	}
	return update.New(update.Options{Client: c, HTTP: httpClient, ReleaseKeys: keys, Platform: runtime.GOOS + "-" + runtime.GOARCH,
		Version: agent.Version, Root: root})
}

func linuxEnv() runEnv {
	return runEnv{
		sleep: agent.RealSleep,
		now:   time.Now,
		newOps: func(d *state.Dir, panel *panelctl.Control, deviceID func() string) device.Ops {
			return linux.NewOps(linux.OpsConfig{State: d, Panel: panel, DeviceID: deviceID, AgentVersion: agent.Version})
		},
		newKiosk: func(d *state.Dir, srv *localapi.Server) agent.Kiosk {
			return linux.NewKiosk(linux.KioskConfig{State: d, Offline: func(msg string) string { return srv.OfflineURL(msg, "") },
				PolicyFile: linux.DefaultPolicyFile})
		},
		newUpdater: realUpdater,
	}
}

// runRun is the run command: the agent itself. It pairs the device if it is not paired yet (the pairing code is
// shown on the screen), then runs until it is stopped. If the server removes the device it pairs again.
func runRun(ctx context.Context, args []string, stdout, stderr io.Writer, env runEnv) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", os.Getenv(serverEnv), "server URL (https); only needed until the device is paired (default $"+serverEnv+")")
	dir := fs.String("state", defaultStateDir, "state directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: mestra-agent run [--server https://…] [--state DIR]")
		return 2
	}
	d, err := state.Open(*dir)
	if err != nil {
		fmt.Fprintf(stderr, "mestra-agent: %v\n", err)
		return 1
	}

	var deviceID atomic.Value
	deviceID.Store("")
	panel := panelctl.NewIdle()
	defer panel.Close()
	ops := env.newOps(d, panel, func() string { return deviceID.Load().(string) })

	httpClient := http.DefaultClient // honours HTTPS_PROXY and NO_PROXY
	bundles, err := appbundle.NewStore(d, httpClient)
	var media *cache.Cache
	if err == nil {
		// The app chooses what the cache fetches: its client never connects to this machine or a link-local address.
		media, err = cache.New(d, cache.NewHTTPClient(http.ProxyFromEnvironment), 0)
	}
	var kv *store.Store
	if err == nil {
		kv, err = store.New(d)
	}
	if err != nil {
		fmt.Fprintf(stderr, "mestra-agent: %v\n", err)
		return 1
	}
	local := localapi.New(localapi.Options{Bundle: bundles, Cache: media, Store: kv, Ops: ops, Panel: panel, Now: env.now,
		PortFile: d.Path("local-port")})
	if _, err := local.Start(ctx); err != nil {
		fmt.Fprintf(stderr, "mestra-agent: %v\n", err)
		return 1
	}
	kiosk := env.newKiosk(d, local)

	say := func(message, code string) {
		if u := local.OfflineURL(message, code); u != "" {
			if err := kiosk.Show(ctx, u); err != nil && ctx.Err() == nil {
				fmt.Fprintf(stderr, "mestra-agent: show the status page: %v\n", err)
			}
		}
	}

	// waitForOperator keeps the process up with the explanation on screen until the service is stopped or
	// restarted (setup restarts it), instead of exiting and being started again every few seconds.
	waitForOperator := func() int {
		for {
			if err := env.sleep(ctx, time.Hour); err != nil {
				return 130
			}
		}
	}

	for {
		p, paired, err := agent.LoadPairing(d)
		if err != nil {
			fmt.Fprintf(stderr, "mestra-agent: %v\n", err)
			return 1
		}
		if !paired {
			if *server == "" {
				say("This device is not set up: it has no server address", "")
				fmt.Fprintf(stderr, "mestra-agent: this device is not paired; give the server with --server or $%s "+
					"(sudo mestra-agent setup --server URL); waiting\n", serverEnv)
				return waitForOperator()
			}
			say("Waiting for network", "")
			show := func(code string) {
				fmt.Fprintf(stdout, "Pairing code: %s\nEnter it on the server to claim this device.\n", code)
				say("Enter this code on the server to claim this screen", code)
			}
			switch err := agent.PairNew(ctx, *server, show, d, env.sleep, env.now); {
			case err == nil:
				say("Paired. Waiting for the server's settings", "")
			case ctx.Err() != nil:
				return 130
			default:
				say("Pairing failed: "+err.Error(), "")
				fmt.Fprintf(stderr, "mestra-agent: %v\n", err)
				return 1
			}
			continue
		}
		*server = p.ServerURL // a device that is removed pairs again with the same server
		deviceID.Store(p.DeviceID)

		// A paired device never makes a new key: its server knows the old one, and a new one would only be
		// refused.
		key, err := devicekey.Load(d)
		if errors.Is(err, devicekey.ErrMissing) {
			say("This device's key is missing. Reset it to pair again", "")
			fmt.Fprintf(stderr, "mestra-agent: this device is paired (%s) but its key (device.key) is missing; "+
				"run 'sudo mestra-agent reset --yes' to pair again as a new device; waiting\n", agent.PairingFile)
			return waitForOperator()
		}
		if err != nil {
			fmt.Fprintf(stderr, "mestra-agent: %v\n", err)
			return 1
		}
		cl := client.New(p.ServerURL, key, p.DeviceID, env.now)
		var updater agent.Updater
		if env.newUpdater != nil {
			updater = env.newUpdater(cl, httpClient)
		}
		a, err := agent.New(agent.Options{
			Client:  cl,
			Updater: updater,
			State:   d,
			Bundles: bundles,
			Cache:   media,
			Store:   kv,
			Local:   local,
			Ops:     ops,
			Kiosk:   kiosk,
			Panel:   panel,
			Now:     env.now,
			Sleep:   env.sleep,
			Log:     stderr,

			WatchEvery: env.watchEvery,
		})
		if err != nil {
			fmt.Fprintf(stderr, "mestra-agent: %v\n", err)
			return 1
		}
		switch err := a.Run(ctx); {
		case ctx.Err() != nil:
			return 130
		case errors.Is(err, agent.ErrUpdated):
			fmt.Fprintln(stderr, "mestra-agent: restarting into the new version")
			return exitUpdated
		case errors.Is(err, agent.ErrRemoved):
			deviceID.Store("")
			say("This screen was removed from the server", "")
			fmt.Fprintln(stderr, "mestra-agent: the server removed this device; pairing again")
		case errors.Is(err, agent.ErrNotPaired):
			deviceID.Store("")
		default:
			fmt.Fprintf(stderr, "mestra-agent: %v\n", err)
			return 1
		}
	}
}

// runOnLinux runs the agent for real.
func runOnLinux(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if runtime.GOOS != "linux" {
		fmt.Fprintln(stderr, "mestra-agent: run is only available on Linux")
		return 2
	}
	return runRun(ctx, args, stdout, stderr, linuxEnv())
}
