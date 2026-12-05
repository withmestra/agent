# Mestra Agent

Mestra Agent is the open signage device layer. It runs on a screen's player machine and does three things:

- hosts an app from any content management system, in a kiosk browser;
- gives that app device APIs (screen power, volume, device information) over a local interface;
- lets the screen be managed remotely: configuration, updates and health reporting.

It is the sibling of [Mestra Panels](https://github.com/withmestra/panels), which drives the display itself.

## Quickstart

You need Go 1.26 or newer to run the fake server, and a Linux machine for the agent. They can be the same
machine.

1. Start the fake server. It makes its keys on first run and prints them.

   ```sh
   go run ./cmd/agent-fakeserver --keys /tmp/fake-keys
   ```

2. On a Linux machine, [install the package](docs/linux-install.md) and point the agent at the fake server
   (plain `http` is allowed for a server on the same machine). The agent prints a pairing code and shows it
   on the screen.

   ```sh
   sudo apt install ./mestra-agent_<version>_<arch>.deb
   sudo mestra-agent setup --server http://127.0.0.1:8088 --kiosk
   sudo journalctl -u mestra-agent -f      # the pairing code is printed here too
   ```

3. Claim the code on the server and give the device an app. The agent picks the config up within a minute
   (the fake server signs it with its key).

   ```sh
   curl http://127.0.0.1:8088/admin/pairs
   curl -d '{"code":"123456"}' http://127.0.0.1:8088/admin/claim        # prints the device id
   curl -X PUT -d '{"app":{"kind":"url","url":"https://example.com"}}' \
        http://127.0.0.1:8088/admin/devices/<device id>/config
   ```

4. Send it a command, for example a screenshot, and read the result:

   ```sh
   curl -d '{"action":"screenshot"}' http://127.0.0.1:8088/admin/devices/<device id>/commands
   curl http://127.0.0.1:8088/admin/devices/<device id>/results
   ```

The [demo app](demoapp/README.md) is a page that calls every device API and shows what comes back. Serve it as
a URL app or zip it as a bundle app to see the APIs on a real screen.

The fake server keeps nothing between runs except its keys, and its `/admin/` routes have no authentication:
it is a test tool, not for production.

## Device APIs

Your app talks to the device through a small HTTP API on the loopback interface: device information, the
clock, a media cache, screenshots, volume, display power, display panel control and a key-value store. The
agent hands the page its address and a token in the URL fragment. The contract is in
[docs/device-api.md](docs/device-api.md).

## Keeping the app on screen

The agent checks the app every 30 seconds and follows three rules. It does not look for causes and does nothing
else.

1. **Restart a dead app.** If the app is not running on two checks in a row, the agent restarts the browser.
2. **Go back after a crash loop.** If a bundle app that has not been marked good is restarted 3 times within
   10 minutes, the agent shows the last bundle that was marked good instead, and does not install the bundle
   it rolled back from again until the config names a different one. A bundle is marked good when it has been
   running for 10 minutes without a gap (one failed check starts the 10 minutes again).
3. **Reboot as a last resort.** If the app has been restarted 6 times within 30 minutes and there is nothing
   to roll back to (a URL app, a bundle that is already good, or no earlier good bundle), the agent reboots the
   machine. It reboots at most once every 60 minutes, and remembers that across reboots.

Restart counts belong to one app version: showing another app, on purpose, is not a crash and starts the
counting again. The counts and the time of the last reboot are kept in `watchdog.json` in the state
directory. Restarts made by the server's restart command are not counted; the `restarts_1h` figure in the
status counts both kinds.

## Updates and keys

Two kinds of key keep a screen under its operator's control, and both are checked on the device.

- **Server keys.** When a device pairs, the server tells it which public keys sign its configuration and
  commands. The device pins them. A config or a heartbeat reply (which carries the commands) that is not signed
  by a pinned key is ignored, and a heartbeat reply must name the device and the request it answers, so a
  network between the screen and the server cannot change what the screen shows or make it run a command. A server replaces its keys by signing
  a config that carries the new set.
- **Release keys.** An agent can update itself, but only to a build the operator's release key has signed. The
  public keys (a comma separated list) are built into the agent when it is made (`update.CompiledKeys`, set with `-ldflags`); an agent
  built with none never updates itself and says so in its status. Make a key and sign a build with
  `mestra-agent release keygen` and `mestra-agent release sign`. Build the agent with
  `-ldflags "-X main.version=<version>"`: `release sign` refuses a build whose embedded version differs from
  `--version` (a file it cannot read the version from is signed with a note).

A new version is installed next to the running one and the launcher (`mestra-agent-launch`, which is never
updated) starts it. If the new version does not report itself healthy, or keeps crashing, the launcher goes
back to the previous version after three starts. A new version that is only offline is not rolled back for it:
it waits for the network. A config the server sends that the new version refuses during its first two minutes
rolls the update back. The wire formats are in [PROTOCOL.md](PROTOCOL.md).

### What is not protected

The device trusts its own local users and processes. The browser's DevTools port on `127.0.0.1` has no
authentication, the device API token is visible on the kiosk browser's command line, and root can read the
device key. Keep untrusted people and programs off the screen's machine. A URL app served over `http://`
exposes its token to the network path; serve URL apps over `https`. See
[docs/linux-install.md](docs/linux-install.md#what-the-device-trusts).

## Testing a server

To test a server that implements [PROTOCOL.md](PROTOCOL.md) against the real agent, run it headless. This
works on any system, needs no display, browser or root, and runs the whole agent loop: pairing, config,
heartbeats, commands and the local device API.

```sh
go run ./cmd/mestra-agent run --headless --server https://your-server --state /tmp/agent-state
```

It prints what a screen would show on standard output (its log goes to standard error):

```text
Pairing code: 482913
Enter it on the server to claim this device.
Showing: https://app.example.com/screen#mestra-agent=...
```

`Pairing code:` appears each time the agent starts pairing (the first time, and again after the server removes
the device); `Showing:` appears for every page the browser would be pointed at, including the agent's own status
page and again after a `restart_app` command. A script can wait for these lines. The address of an app carries
the device API's token in its fragment, so treat the output as a secret.

The machine is simulated: a volume or display power command is recorded and reported done, `reboot` is reported
done and nothing restarts, and `screenshot` uploads a 64 by 36 PNG made in code. There is no self-update (no
release keys are compiled in). The state directory and the log file are real, so use a fresh `--state` for a
fresh device; delete the directory to pair again as a new one. Only `--headless` skips the
Linux requirement of `run`, and it refuses to start without a `--state` of its own (not the default
directory), so a test never takes over a real device's identity.

Headless does not exercise the browser: there is no browser to die, so the watchdog's restart and
status-page paths, and the kiosk's offline handling, are not tested this way. A URL app's host must be ASCII
(punycode for an international name) for the browser policy the real kiosk writes to name it.

## Platforms

- **Linux** (amd64 and arm64): works now. A `.deb` installs it; see [docs/linux-install.md](docs/linux-install.md).
  [docs/hardware-checklist.md](docs/hardware-checklist.md) is the manual test run on a real machine.
- **Windows and Android**: next. The Windows and macOS builds in a release are of the fake server only.

## Relation to Mestra

The agent works with any server that implements [PROTOCOL.md](PROTOCOL.md). [Mestra](https://withmestra.com)
hosts one, and a CMS can host its own: the protocol is small, and `agent-fakeserver` is a working reference to
test against.

## Status

Pre-release. Nothing here is stable yet.

## Licence

Apache License 2.0; see [LICENSE](LICENSE).
