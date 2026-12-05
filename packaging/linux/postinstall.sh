#!/bin/sh
# Runs after the package is unpacked. It makes the kiosk user and enables the agent. It never changes the boot
# target: `mestra-agent setup --kiosk` does that, when the operator asks.
set -e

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
    systemctl enable mestra-agent.service || true
    # A machine that has been set up (it has a server address) runs the new version at once. A fresh
    # install waits for `mestra-agent setup --server URL`.
    if [ -f /etc/mestra-agent/agent.env ]; then
        systemctl restart mestra-agent.service || true
    fi
fi

if [ ! -f /etc/mestra-agent/agent.env ]; then
    echo "Mestra Agent is installed. Next: sudo mestra-agent setup --server https://your-server [--kiosk]"
fi
exit 0
