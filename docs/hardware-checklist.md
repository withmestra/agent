# Hardware checklist

The manual run before a release, on a real Linux machine with a real display panel attached. The automated
tests use fakes of the browser, the display and systemd; this is the check that the real ones behave the same.
Record the machine (board or PC model, distribution and release, `systemctl --version`, panel model and
connection) and the result of every step.

Set up a fake or test server first (`agent-fakeserver`, or any server that implements the protocol) and a
release key (`mestra-agent release keygen`), and build the package with that key so updates work:
`MESTRA_AGENT_RELEASE_KEYS=<public key> scripts/package-deb.sh <version> <arch>`. Keep a second build with a
higher version, signed with the same key, for the update steps.

## Install and pair

- [ ] `apt install ./mestra-agent_<version>_<arch>.deb` succeeds; dependencies come from the distribution.
- [ ] `systemctl --version` reports 247 or newer.
- [ ] `ls -l /opt/mestra-agent` shows `mestra-agent-launch`, `versions/<version>/mestra-agent` and `current`
      pointing at it. `id mestra-kiosk` exists.
- [ ] `systemctl get-default` is unchanged after installing.
- [ ] `sudo mestra-agent setup --server <url>` prints each command it runs and does not change the boot
      target. Run it again with `--kiosk`: it runs `systemctl set-default graphical.target`.
- [ ] After a reboot the machine boots into the kiosk screen and shows a pairing code, and the code is in the
      journal.
- [ ] Claiming the code on the server pairs the device. The server shows the
      version, platform and hostname.

## The kiosk session

These check the parts of the units that were written without hardware.

- [ ] `cage` starts under `PAMName=login` on tty1 with `NoNewPrivileges=yes` and `ProtectSystem=full`;
      `journalctl -u mestra-agent-kiosk` has no permission errors, and `loginctl` shows a session for
      `mestra-kiosk` on seat0.
- [ ] Chromium opens full screen with no keyboard or mouse attached (`WLR_LIBINPUT_NO_DEVICES=1`) and also
      with them attached; a keyboard can not leave the kiosk.
- [ ] Chromium starts without `--ozone-platform` and runs on Wayland (not through XWayland): the screenshot
      command works and `ps` shows no Xwayland.
- [ ] `/var/lib/mestra-agent-kiosk/chromium` is created, owned by `mestra-kiosk`, and survives a reboot.
- [ ] The URL and DevTools port reach the browser through the unit's credentials: `systemctl show
      mestra-agent-kiosk -p LoadCredential` lists both, and the files under `/var/lib/mestra-agent` stay
      unreadable to `mestra-kiosk`.
- [ ] `wlr-randr` works against `cage`: as `mestra-kiosk` with `WAYLAND_DISPLAY=wayland-0` and
      `XDG_RUNTIME_DIR=/run/user/<uid>`, it lists the output. If `cage` does not offer the protocol, display
      power by `wlr-randr` is unsupported on that machine: record it.

## Apps

- [ ] **URL app.** Set the app to a hosted page. It appears on the screen. The page can read
      `location.hash` and calls the device API (use the demo app, served from any host).
- [ ] **Bundle app.** Set the app to the demo app zipped as a bundle (see `demoapp/README.md`). It downloads,
      installs and shows from `http://127.0.0.1:<port>/app/`. Every call on the demo page succeeds or
      answers `unsupported` with a clear message.
- [ ] **URL app on another server calls the device API.** Serve the demo app from another machine on the
      network (a non-loopback `https` origin) and set it as the URL app. Every call on the demo page reaches the
      agent: none fails with a network or "local network access" error in the browser log. Check that
      `/etc/chromium/policies/managed/mestra-agent.json` names that origin and that `chrome://policy` (open it
      in a desktop Chromium on the same machine, or read the browser log) shows the policy loaded. Switch to a
      bundle app: the file is removed.
- [ ] Switching between a URL app and a bundle app, and to a new bundle version, works without a reboot.

## Network

- [ ] **Offline at boot.** Boot with the cable out. A bundle app plays. A URL app is opened anyway: if it
      loads (from a service worker or cache) it stays; if the browser cannot load it, the status page replaces
      the browser's error page within about 15 seconds. Plug the cable in: the app appears within about
      15 seconds.
- [ ] **Cable pulled for 10 minutes while the app runs.** A bundle app keeps playing, a URL app shows what it
      can. The agent does not restart the browser or reboot. After the cable is back the heartbeat resumes and
      the server shows the device online.

## Power cuts

- [ ] **During a bundle swap.** Set a new bundle version and cut the power while it downloads, then once more
      while it installs (watch the journal for the moment). After boot the screen shows a complete bundle,
      the old one or the new one, never a partial one, and the agent finishes the install on its own.
- [ ] **During an update.** Offer a newer build and cut the power while it downloads, then right after the
      agent exits for the update. After boot `current` points at a complete version, the agent runs, and the
      next check installs the update.

## Commands and the display

Send each command from the server and read the result.

- [ ] `reboot`: the machine reboots and the agent comes back.
- [ ] `restart_app`: the browser restarts and the app returns.
- [ ] `refetch`: the config is fetched at once.
- [ ] `screenshot`: the uploaded image is the screen as it is.
- [ ] `logs`: the upload holds the agent's recent log.
- [ ] `volume`: set 20 then 80; the sound level follows and `GET /volume` agrees.
- [ ] `display_power`: off then on, with and without a display panel configured. Without one, this goes
      through `wlr-randr`.
- [ ] `panel`: with a panel configured, power, input and brightness commands reach the panel; the panel's
      state in the status is right. A command the panel cannot do answers `unsupported`.
- [ ] The on/off windows in the settings turn the display off and on at the set times.

## Watchdog

- [ ] Kill Chromium (`sudo pkill -f chromium`, exact process ids only if other things run) once: the agent
      restarts it within about a minute and the app returns.
- [ ] Kill it three times in 10 minutes with a bundle app that was not yet marked good: the agent shows the
      last good bundle instead. With a URL app, kill it six times in 30 minutes: the agent reboots the
      machine, once, and does not reboot again within the hour.
- [ ] The restart counts are in `/var/lib/mestra-agent/watchdog.json` and survive a reboot.

## Reboot survival

- [ ] Pull the power plug with the app running. After boot the same app is on the screen, the device is still
      paired, and the config seq has not gone back.

## Update and rollback

- [ ] **Update.** Offer a higher version signed with the release key. The agent downloads it, installs it,
      exits with status 75 (the journal says so), the launcher starts the new version, and the status shows
      the new `agent_version` and update state `good` after it is healthy. The old version stays on disk.
- [ ] **Forced rollback.** Offer a build that crashes at start (or kill the new agent as soon as it starts,
      three times). The launcher goes back to the previous version, the status shows the update `rolled_back`,
      and the same version is not offered again until a newer one is.
- [ ] **Offline after an update.** Install an update, then pull the network cable before it confirms
      itself. The new build stays running and pending, and is not rolled back for being offline. Plug the
      cable in: it confirms itself and the update state becomes `good`.
- [ ] A build signed with another key, or with a changed file, is refused and nothing is installed.
- [ ] Removing the package (`apt remove`) stops the kiosk and the agent; `apt purge` removes the state.
