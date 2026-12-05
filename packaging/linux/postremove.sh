#!/bin/sh
# Runs after the package is removed. Only a purge deletes the device's identity and settings.
set -e
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi
if [ "$1" = purge ]; then
    rm -rf /opt/mestra-agent /etc/mestra-agent /var/lib/mestra-agent /var/lib/mestra-agent-kiosk
    if getent passwd mestra-kiosk >/dev/null; then
        userdel mestra-kiosk || true
    fi
fi
exit 0
