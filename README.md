# Mestra Agent

Mestra Agent is the open signage device layer. It runs on a screen's player machine and does three things:

- hosts an app from any content management system, in a kiosk browser;
- gives that app device APIs (screen power, volume, device information) over a local interface;
- lets the screen be managed remotely: configuration, updates and health reporting.

It is the sibling of [Mestra Panels](https://github.com/withmestra/panels), which drives the display itself.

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

## Status

Pre-release. Nothing here is stable yet.

## Licence

Apache License 2.0; see [LICENSE](LICENSE).
