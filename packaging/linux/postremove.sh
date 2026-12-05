#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Runs after the package is removed. Only a purge deletes the device's identity and settings.
set -e
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi
# The current link is not part of the package; drop it if the removal left it dangling. (An upgrade
# does not: adopt-package repairs the link then.)
case "$1" in
    remove|purge)
        if [ -L /opt/mestra-agent/current ] && [ ! -e /opt/mestra-agent/current ]; then
            rm -f /opt/mestra-agent/current
        fi
        # The browser policy the agent writes for a URL app means nothing without the agent.
        rm -f /etc/chromium/policies/managed/mestra-agent.json
        ;;
esac
if [ "$1" = purge ]; then
    rm -rf /opt/mestra-agent /etc/mestra-agent /var/lib/mestra-agent /var/lib/mestra-agent-kiosk
    if getent passwd mestra-kiosk >/dev/null; then
        userdel mestra-kiosk || true
    fi
fi
exit 0
