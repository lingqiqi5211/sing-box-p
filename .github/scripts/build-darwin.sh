#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
if [[ $PWD == /work/workspace ]]; then
  export PATH="/opt/go/bin:$PATH" TMPDIR=/tmp GOPATH=/work/go GOCACHE=/work/gocache
fi
export GOTOOLCHAIN=local GOOS=darwin GOARCH=arm64 CGO_ENABLED=1
SDKROOT=$(xcrun --sdk macosx --show-sdk-path)
export SDKROOT
version=${1:?missing build version}
tags=$(<release/DEFAULT_BUILD_TAGS)
go version
go build -buildvcs=false -trimpath -tags "$tags" \
  -ldflags "-s -buildid= -X github.com/sagernet/sing-box/constant.Version=${version}-077 $(<release/LDFLAGS)" \
  -o sing-box ./cmd/sing-box
test "$(lipo -archs sing-box)" = arm64
test "$(./sing-box version --name)" = "${version}-077"
