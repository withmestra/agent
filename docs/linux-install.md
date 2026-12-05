# Installing on Linux

The `.deb` package installs the agent, its launcher and two systemd units, and sets up a kiosk user. It is for
amd64 and arm64 machines.

## Requirements

- **systemd 247 or newer.** The kiosk unit hands the browser its address with `LoadCredential=`, which needs
  it. Debian 12, Ubuntu 22.04 and Raspberry Pi OS (bookworm) and later have it.
- A real `chromium` package. Debian and Raspberry Pi OS have one. On Ubuntu, `chromium` is a stub for a snap,
  which does not suit a kiosk; install Chromium from another source first.
- The package depends on `cage` (the kiosk compositor), `chromium`, `wireplumber` or `alsa-utils` (volume)
  and `wlr-randr` (turning the display off and on when no display panel is configured). `apt` installs them.
- A server that implements [PROTOCOL.md](../PROTOCOL.md), reachable over `https`.

## Install

Download the `.deb` for your machine from the release page, check it against `SHA256SUMS`, and install it:

```sh
sha256sum --check --ignore-missing SHA256SUMS
sudo apt install ./mestra-agent_<version>_<arch>.deb
```

Releases are not signed yet; the checksums only tell you the download is whole.

Then tell the agent where its server is:

```sh
sudo mestra-agent setup --server https://your-server.example.com --kiosk
```

`setup` writes the server address to `/etc/mestra-agent/agent.env`, enables and starts `mestra-agent.service`,
and prints each command it runs. With `--kiosk` it also runs `systemctl set-default graphical.target`, so the
machine boots into the kiosk screen. Without `--kiosk` the boot target is left alone; the package itself never
changes it. Run `setup` again to change the server.

The agent shows a pairing code on the screen (and in `journalctl -u mestra-agent`). Enter it on the server to
claim the device. The server then gives it an app.

## What gets installed

| Path | What |
| --- | --- |
| `/opt/mestra-agent/mestra-agent-launch` | Starts the right version of the agent. Never updated by the agent. |
| `/opt/mestra-agent/versions/<version>/mestra-agent` | The agent. A self-update adds another directory beside it. |
| `/opt/mestra-agent/current` | A link to the version to run. Made by the install script, not owned by the package. |
| `/opt/mestra-agent/packaged` | A link to the version this package carries. |
| `/usr/bin/mestra-agent` | A link to `current`, for `setup`, `pair`, `reset` and `release`. |
| `/lib/systemd/system/mestra-agent.service` | The agent. Runs as root; started by the launcher. |
| `/lib/systemd/system/mestra-agent-kiosk.service` | Chromium full screen in `cage`, as the `mestra-kiosk` user. The agent starts and restarts it; it is not enabled at boot. |
| `/etc/mestra-agent/agent.env` | `MESTRA_AGENT_SERVER=...`, written by `setup`. |
| `/var/lib/mestra-agent/` | The agent's state: device key, pairing, config, apps, cache, store. Readable by root only. |
| `/var/lib/mestra-agent-kiosk/` | The kiosk browser's profile, owned by `mestra-kiosk`. |

The package creates the system user `mestra-kiosk` (no login shell) and adds it to the `video`, `audio`,
`render` and `input` groups that exist. The agent runs as root because it restarts the kiosk unit, reboots the
machine and writes its own updates; the browser, which loads the content, is the unprivileged part.

The versioned layout is what lets the agent update itself: it installs a new version beside the running one,
moves `current`, and the launcher rolls back if the new version does not come up healthy. Installing a newer
package moves `current` to the packaged version only when that is newer than the version it names, so a
machine that has updated itself past the package keeps the newer build.

## Day to day

```sh
systemctl status mestra-agent            # is it running
journalctl -u mestra-agent -f            # the agent's log
journalctl -u mestra-agent-kiosk -f      # the browser's log
sudo mestra-agent reset --yes            # forget the pairing; pair again as a new device
```

## Removing

`apt remove mestra-agent` stops and disables the services and removes the package's files. It leaves the
device's key, pairing and config (`/var/lib/mestra-agent`), the kiosk profile (`/var/lib/mestra-agent-kiosk`),
`/etc/mestra-agent`, any version the agent installed itself under `/opt/mestra-agent/versions`, and the
`mestra-kiosk` user, so installing again picks up where it left off.

`apt purge mestra-agent` also deletes `/opt/mestra-agent`, `/etc/mestra-agent`, `/var/lib/mestra-agent`,
`/var/lib/mestra-agent-kiosk` and the `mestra-kiosk` user. A purged device pairs again as a new device.

## Building the package

```sh
scripts/package-deb.sh 0.1.0 arm64          # writes dist/mestra-agent_0.1.0_arm64.deb
```

The script builds the binaries and runs nfpm (a pinned version, fetched by `go run`). Set
`MESTRA_AGENT_RELEASE_KEYS` to the comma separated list of release public keys to build into the agent so it can
update itself. `go test ./packaging/...` builds a package and compares its file list with a golden list; it
needs `dpkg-deb` and is skipped without it.
