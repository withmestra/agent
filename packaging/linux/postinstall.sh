#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Runs after the package is unpacked. It makes the kiosk user and enables the agent. It never changes the boot
# target: `mestra-agent setup --kiosk` does that, when the operator asks.
set -e

case "$1" in
    configure)
        if ! getent passwd mestra-kiosk >/dev/null; then
            useradd --system --home-dir /var/lib/mestra-agent-kiosk --no-create-home \
                --shell /usr/sbin/nologin --comment "Mestra Agent kiosk" mestra-kiosk
        fi
        # The kiosk browser needs the display, sound and input devices; add the groups this machine has.
        for g in video audio render input; do
            if getent group "$g" >/dev/null; then
                usermod --append --groups "$g" mestra-kiosk
            fi
        done

        # Run the packaged version, unless the agent has updated itself past it.
        /opt/mestra-agent/packaged adopt-package || echo "mestra-agent: could not choose the version to run; the launcher will pick one at start" >&2

        if [ -d /run/systemd/system ]; then
            systemctl daemon-reload || true
            # Enable on a fresh install only ($2 is the old version on an upgrade), so an operator's
            # `systemctl disable` survives upgrades.
            if [ -z "$2" ]; then
                systemctl enable mestra-agent.service || true
            fi
            # A machine that has been set up (it has a server address) runs the new version at once, unless the
            # operator has disabled the service. A fresh install waits for `mestra-agent setup --server URL`.
            if [ -f /etc/mestra-agent/agent.env ] && systemctl is-enabled --quiet mestra-agent.service; then
                systemctl restart mestra-agent.service || true
            fi
        fi

        if [ ! -f /etc/mestra-agent/agent.env ]; then
            echo "Mestra Agent is installed. Next: sudo mestra-agent setup --server https://your-server [--kiosk]"
        fi
        ;;
esac
exit 0
