#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs the scrub, then fails while any TODO(owner) placeholder remains.
set -u
cd "$(dirname "$0")/.."

status=0
./scripts/scrub.sh || status=1

hits=$(grep -rn \
  --exclude-dir=.git --exclude-dir=.superpowers \
  --exclude=scrub.sh --exclude=release-ready.sh \
  -e 'TODO(owner)' . 2>/dev/null)
if [ -n "$hits" ]; then
  echo "release-ready: placeholders to fill in:" >&2
  echo "$hits"
  status=1
fi
[ "$status" -eq 0 ] && echo "release-ready: ok"
exit "$status"
