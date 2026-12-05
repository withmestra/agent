// SPDX-License-Identifier: Apache-2.0

package linux

import (
	"fmt"
	"strings"
)

// Names of the two systemd units and of the files the agent hands the kiosk unit.
const (
	AgentUnitName = "mestra-agent.service"
	KioskUnitName = "mestra-agent-kiosk.service"
	// KioskUser is the unprivileged account the browser runs as.
	KioskUser = "mestra-kiosk"

	kioskURLFile     = "kiosk-url"
	devToolsPortFile = "devtools-port"
)

// UnitConfig holds the places the unit files point at. DefaultUnitConfig has the values the packages use.
type UnitConfig struct {
	// Binary is what the service runs: the launcher, which starts the installed agent version (and goes back to
	// the previous one when an update does not come up).
	Binary string
	// StateDir is the agent's state directory.
	StateDir string
	// KioskStateDir is where the browser keeps its profile. systemd creates it for the kiosk user; the agent's own
	// state directory is private to the agent's user and the browser cannot reach into it.
	KioskStateDir string
}

// DefaultUnitConfig is the layout the packages install.
func DefaultUnitConfig() UnitConfig {
	return UnitConfig{
		Binary:        "/opt/mestra-agent/mestra-agent-launch",
		StateDir:      "/var/lib/mestra-agent",
		KioskStateDir: "/var/lib/mestra-agent-kiosk",
	}
}

// AgentUnit returns the systemd unit that runs the agent. It runs as root: the agent restarts the kiosk unit,
// reboots the machine and updates its own files.
func AgentUnit(c UnitConfig) string {
	var b strings.Builder
	b.WriteString("# Mestra Agent: keeps the screen's app running and talks to the server.\n")
	b.WriteString("[Unit]\n")
	b.WriteString("Description=Mestra Agent\n")
	b.WriteString("Documentation=https://github.com/withmestra/agent\n")
	b.WriteString("After=network-online.target\n")
	b.WriteString("Wants=network-online.target\n")
	b.WriteString("\n[Service]\n")
	b.WriteString("Type=simple\n")
	b.WriteString("# The server address is only needed for the first pairing: MESTRA_AGENT_SERVER=https://... in this file.\n")
	b.WriteString("# A proxy goes here too: HTTPS_PROXY=http://proxy:3128 and NO_PROXY=... (the kiosk browser reads it as well).\n")
	b.WriteString("EnvironmentFile=-/etc/mestra-agent/agent.env\n")
	fmt.Fprintf(&b, "ExecStart=%s run --state %s\n", c.Binary, c.StateDir)
	b.WriteString("# 130 is how the agent exits when it is stopped, 75 how it exits after installing an update.\n")
	b.WriteString("SuccessExitStatus=130 75\n")
	b.WriteString("Restart=always\n")
	b.WriteString("RestartSec=5\n")
	b.WriteString("NoNewPrivileges=yes\n")
	b.WriteString("PrivateTmp=yes\n")
	return b.String()
}

// KioskUnit returns the systemd unit that runs the browser: the cage compositor on the first virtual terminal
// with Chromium full screen in it, as the unprivileged kiosk user.
//
// The agent starts and restarts this unit when it has a page to show, so the unit has no [Install] section.
// The address of the page and the DevTools port reach it as credentials: systemd reads the two files the agent
// writes in its state directory (which the kiosk user cannot open) and shows them to the unit in
// $CREDENTIALS_DIRECTORY. This needs systemd 247 or newer.
func KioskUnit(c UnitConfig) string {
	var b strings.Builder
	b.WriteString("# Mestra Agent kiosk: Chromium full screen in the cage compositor. The agent starts and restarts it.\n")
	b.WriteString("[Unit]\n")
	b.WriteString("Description=Mestra Agent kiosk browser\n")
	b.WriteString("Documentation=https://github.com/withmestra/agent\n")
	b.WriteString("After=systemd-user-sessions.service getty@tty1.service\n")
	b.WriteString("Conflicts=getty@tty1.service\n")
	b.WriteString("# The agent decides when the browser has failed too often, so systemd never stops restarting it.\n")
	b.WriteString("StartLimitIntervalSec=0\n")
	b.WriteString("\n[Service]\n")
	b.WriteString("Type=simple\n")
	fmt.Fprintf(&b, "User=%s\n", KioskUser)
	b.WriteString("PAMName=login\n")
	b.WriteString("TTYPath=/dev/tty1\n")
	b.WriteString("TTYReset=yes\n")
	b.WriteString("TTYVHangup=yes\n")
	b.WriteString("TTYVTDisallocate=yes\n")
	b.WriteString("StandardInput=tty-fail\n")
	b.WriteString("StandardOutput=journal\n")
	b.WriteString("StandardError=journal\n")
	b.WriteString("UtmpIdentifier=tty1\n")
	b.WriteString("UtmpMode=user\n")
	b.WriteString("# A screen with no keyboard or mouse still starts.\n")
	b.WriteString("Environment=WLR_LIBINPUT_NO_DEVICES=1\n")
	b.WriteString("# A proxy set for the agent (HTTPS_PROXY, NO_PROXY in this file) applies to the browser too.\n")
	b.WriteString("EnvironmentFile=-/etc/mestra-agent/agent.env\n")
	fmt.Fprintf(&b, "LoadCredential=%s:%s/%s\n", kioskURLFile, c.StateDir, kioskURLFile)
	fmt.Fprintf(&b, "LoadCredential=%s:%s/%s\n", devToolsPortFile, c.StateDir, devToolsPortFile)
	b.WriteString("StateDirectory=mestra-agent-kiosk\n")
	b.WriteString("StateDirectoryMode=0700\n")
	b.WriteString("# $$ is a literal $ in a unit file; the shell does the substitution.\n")
	fmt.Fprintf(&b, "ExecStart=/bin/sh -c 'exec cage -s -- chromium --kiosk --no-first-run --noerrdialogs --disable-translate "+
		"--remote-debugging-address=127.0.0.1 --remote-debugging-port=\"$$(cat \"$$CREDENTIALS_DIRECTORY/%s\")\" "+
		"--user-data-dir=%s/chromium \"$$(cat \"$$CREDENTIALS_DIRECTORY/%s\")\"'\n", devToolsPortFile, c.KioskStateDir, kioskURLFile)
	b.WriteString("Restart=always\n")
	b.WriteString("RestartSec=3\n")
	b.WriteString("NoNewPrivileges=yes\n")
	b.WriteString("ProtectSystem=full\n")
	return b.String()
}
