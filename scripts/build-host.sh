#!/bin/sh
# Builds tailpocket-host (and the phone CLI and tailpocket-relay, into build/) for every desktop platform into sdk/node/bin/.
# Usage: scripts/build-host.sh [goos-goarch ...]   (default: all five)
set -eu
cd "$(dirname "$0")/.."
# The toolchain go.mod names, also when a newer Go is installed: the files then match the release.
GOTOOLCHAIN=$(awk '$1 == "toolchain" {print $2}' go.mod)
export GOTOOLCHAIN
version=$(awk -F '"' '/^const Version = "/ {print $2}' connecthost/secure.go)
[ -n "$version" ] || { echo "connecthost/secure.go does not name a TailPocket version" >&2; exit 1; }
targets="${*:-darwin-arm64 darwin-amd64 linux-amd64 linux-arm64 windows-amd64}"
native="$(go env GOHOSTOS)-$(go env GOHOSTARCH)"
mkdir -p sdk/node/bin build
for t in $targets; do
  os="${t%-*}"; arch="${t#*-}"; ext=""
  [ "$os" = windows ] && ext=".exe"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -buildvcs=false -ldflags="-s -w" -tags ts_omit_ssh \
    -o "sdk/node/bin/tailpocket-host-$t$ext" ./cmd/tailpocket-host
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -buildvcs=false -ldflags="-s -w" -tags ts_omit_ssh \
    -o "build/tailpocket-phone-$t$ext" ./cmd/tailpocket-phone
  relay="build/tailpocket-relay-$t$ext"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -buildvcs=false -ldflags="-s -w -X main.version=$version" \
    -o "$relay" ./cmd/tailpocket-relay
  if [ "$t" = "$native" ]; then
    reported=$("$relay" -version) && [ "$reported" = "tailpocket-relay $version" ] ||
      { echo "$relay: expected 'tailpocket-relay $version', got '${reported:-no output}'" >&2; exit 1; }
  fi
  echo "built $t"
done
