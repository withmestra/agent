#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Fails if the repository mentions anything internal to the company that
# published it: issue numbers, planning ids, local paths, or private module paths.
# Portable: plain grep, works on macOS and Linux.
set -u
cd "$(dirname "$0")/.."

patterns='#[0-9]{2,}|\bT[0-9]+[a-z]?\b|\bTask [0-9]+|\([HLI][0-9]+\)|\b[HLMCI][0-9]+\b[:,)]|mestra/internal|/home/[a-z]'
# Matched without regard to case.
words='FLAGGED|/Users/'

scan() {
  grep -rEn "$@" \
    --exclude-dir=.git --exclude-dir=.superpowers \
    --exclude=scrub.sh --exclude=release-ready.sh . 2>/dev/null
}
hits=$(scan -e "$patterns"; scan -i -e "$words")

if [ -n "$hits" ]; then
  echo "scrub: internal references found:" >&2
  echo "$hits"
  exit 1
fi
echo "scrub: clean"
