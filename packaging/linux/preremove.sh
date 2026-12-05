#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Runs before the package is removed. An upgrade keeps the units running (the new package restarts them).
set -e
case "$1" in
    remove|deconfigure)
        if [ -d /run/systemd/system ]; then
            systemctl stop mestra-agent.service mestra-agent-kiosk.service || true
            systemctl disable mestra-agent.service || true
        fi
        ;;
esac
exit 0
