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
- **A synchronised clock.** Requests are signed with the time and the server refuses ones too far off, and
  `https` needs a clock in the right year. Keep `systemd-timesyncd` (or another NTP client) running; a board
  without a battery-backed clock, like a Raspberry Pi, starts with a wrong time until it syncs. The agent
  retries after a clock error, but it cannot pair or fetch its config until the clock is right.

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
changes it. `setup` changes only the server line in `agent.env`; anything else you put there (a proxy) stays.

To move a paired device to another server, reset it first, then run `setup` with the new address: a paired
device keeps talking to the server it paired with, whatever `agent.env` says.

```sh
sudo mestra-agent reset --yes
sudo mestra-agent setup --server https://other-server.example.com
```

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
| `/etc/mestra-agent/agent.env` | `MESTRA_AGENT_SERVER=...`, written by `setup`, and a proxy if you add one. Mode 0600, owned by root; systemd reads it for both units, so the browser's user never needs to. |
| `/etc/chromium/policies/managed/mestra-agent.json` | Written by the agent while the screen shows a URL app: lets that app's origin call the device API (see below). Removed for a bundle app. |
| `/var/lib/mestra-agent/` | The agent's state: device key, pairing, config, apps, cache, store. Readable by root only. |
| `/var/lib/mestra-agent-kiosk/` | The kiosk browser's profile, owned by `mestra-kiosk`. |

The package creates the system user `mestra-kiosk` (no login shell) and adds it to the `video`, `audio`,
`render` and `input` groups that exist. The agent runs as root because it restarts the kiosk unit, reboots the
machine and writes its own updates; the browser, which loads the content, is the unprivileged part.

The versioned layout is what lets the agent update itself: it installs a new version beside the running one,
moves `current`, and the launcher rolls back if the new version does not come up healthy. Installing a newer
package moves `current` to the packaged version only when that is newer than the version it names, so a
machine that has updated itself past the package keeps the newer build.

## Proxies

Put the standard variables in `/etc/mestra-agent/agent.env`; both the agent and the kiosk browser get them from it (systemd reads the file as root, and `setup` keeps it readable by root only, since a proxy line may carry a password):

```sh
HTTPS_PROXY=http://proxy.example.com:3128
NO_PROXY=127.0.0.1,localhost
```

Keep `127.0.0.1` and `localhost` in `NO_PROXY`: the browser reaches the agent's local server there. Run
`sudo systemctl restart mestra-agent` after a change. Only a plain HTTP proxy given this way is supported;
proxies that need NTLM or Kerberos sign-in, and automatic configuration (PAC files, WPAD), are not supported.

## A URL app and the device API

Chromium's Local Network Access rules stop a page from a server on the network calling an address on the
machine itself, which is where the device API lives. While the screen shows a URL app the agent writes a
managed Chromium policy naming that app's origin (`LocalNetworkAccessAllowedForUrls` and
`LoopbackNetworkAllowedForUrls`) to `/etc/chromium/policies/managed/mestra-agent.json`, and removes it when the
app is a bundle. Chromium reads it when it starts, which the agent arranges. If your Chromium reads policies
from another directory, copy the file there.

A URL app gets its device API token in the address. Serve it over `https`: with `http://` the token crosses the
network in clear, and anyone on the path can read it and call the device API while the app is configured.

## What the device trusts

The agent protects the device from the network: everything it gets from its server is signed, and the device
API listens on `127.0.0.1` only and needs a token. It does not protect the device from itself. Local users and
processes are trusted:

- Any local process can connect to the browser's DevTools port on `127.0.0.1`, which has no authentication,
  and through it read or drive the page.
- The device API token is on the kiosk browser's command line (in the page address), so any local user can see
  it with `ps`.
- Root can read the device key and everything the agent stores.

Do not give untrusted people a shell on a screen, and do not run untrusted programs on it.

## Day to day

```sh
systemctl status mestra-agent            # is it running
journalctl -u mestra-agent -f            # the agent's log
journalctl -u mestra-agent-kiosk -f      # the browser's log
sudo mestra-agent reset --yes            # forget the pairing and erase apps, media, store and browser profile
```

## Removing

`apt remove mestra-agent` stops and disables the services and removes the package's files. It leaves the
device's key, pairing and config (`/var/lib/mestra-agent`), the kiosk profile (`/var/lib/mestra-agent-kiosk`),
`/etc/mestra-agent`, any version the agent installed itself under `/opt/mestra-agent/versions`, and the
`mestra-kiosk` user, so installing again picks up where it left off.

`apt purge mestra-agent` also deletes `/opt/mestra-agent`, `/etc/mestra-agent`, `/var/lib/mestra-agent`,
`/var/lib/mestra-agent-kiosk` and the `mestra-kiosk` user. A purged device pairs again as a new device. Both
remove the Chromium policy file the agent wrote.

## Building the package

```sh
scripts/package-deb.sh 0.1.0 arm64          # writes dist/mestra-agent_0.1.0_arm64.deb
```

The script builds the binaries and runs nfpm (a pinned version, fetched by `go run`). Set
`MESTRA_AGENT_RELEASE_KEYS` to the comma separated list of release public keys to build into the agent so it can
update itself. `go test ./packaging/...` builds a package and compares its file list with a golden list; it
needs `dpkg-deb` and is skipped without it.
