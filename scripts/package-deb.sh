#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds the .deb for one architecture.
#
#   scripts/package-deb.sh VERSION ARCH [OUT_DIR]
#
# VERSION is the version without a leading v (0.1.0); ARCH is amd64 or arm64; OUT_DIR defaults to dist/.
# The package holds the binaries in BIN_DIR if that is set (it must hold mestra-agent and mestra-agent-launch
# built for ARCH); otherwise they are built here. MESTRA_AGENT_RELEASE_KEYS, if set, is the comma separated
# list of release public keys built into the agent for self-update (see update.CompiledKeys).
# NFPM overrides the command that runs nfpm (default: the pinned version below, run with go run).
set -euo pipefail
cd "$(dirname "$0")/.."

NFPM_VERSION=v2.49.0

version=${1:?usage: package-deb.sh VERSION ARCH [OUT_DIR]}
arch=${2:?usage: package-deb.sh VERSION ARCH [OUT_DIR]}
out=${3:-dist}
case "$arch" in amd64 | arm64) ;; *) echo "package-deb: ARCH must be amd64 or arm64" >&2; exit 2 ;; esac
case "$version" in v*) echo "package-deb: give the version without a leading v" >&2; exit 2 ;; esac

mkdir -p "$out"
out=$(cd "$out" && pwd)

if [ -z "${BIN_DIR:-}" ]; then
  BIN_DIR=$(mktemp -d)
  trap 'rm -rf "$BIN_DIR"' EXIT
  ldflags="-s -w -X main.version=$version -X withmestra.com/agent/update.CompiledKeys=${MESTRA_AGENT_RELEASE_KEYS:-}"
  for cmd in mestra-agent mestra-agent-launch; do
    CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "$ldflags" -o "$BIN_DIR/$cmd" "./cmd/$cmd"
  done
fi
BIN_DIR=$(cd "$BIN_DIR" && pwd)

export VERSION=$version ARCH=$arch BIN_DIR
if [ -n "${NFPM:-}" ]; then
  $NFPM package --config packaging/linux/nfpm.yaml --packager deb --target "$out/mestra-agent_${version}_${arch}.deb"
else
  # nfpm's module needs a newer Go than this one; let go run fetch it even where GOTOOLCHAIN=local is set (as
  # actions/setup-go does).
  GOTOOLCHAIN=auto go run github.com/goreleaser/nfpm/v2/cmd/nfpm@$NFPM_VERSION package \
    --config packaging/linux/nfpm.yaml --packager deb --target "$out/mestra-agent_${version}_${arch}.deb"
fi
echo "package-deb: $out/mestra-agent_${version}_${arch}.deb"
