#!/bin/bash
# Builds the proxy for every supported system into a folder, with a list of checksums.
#
#   scripts/build-release.sh 2.0.0 dist
set -euo pipefail
version=${1:?usage: build-release.sh <version> <folder>}
out=${2:?usage: build-release.sh <version> <folder>}
mkdir -p "$out"
for target in linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64; do
  os=${target%/*} arch=${target#*/} ext=""
  [ "$os" = windows ] && ext=.exe
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=$version" \
    -o "$out/MicroMITMProxy-$version-$os-$arch$ext" .
done
(cd "$out" && sha256sum MicroMITMProxy-* > SHA256SUMS)
ls -l "$out"
