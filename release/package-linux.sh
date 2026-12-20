#!/usr/bin/env bash
# Run from the repository root. No network downloads of mutable rulesets.
set -euo pipefail
export CGO_ENABLED=0 GOOS=linux GOARCH="${GOARCH:-amd64}"
case "$GOARCH" in
  amd64) name=linux-64 ;;
  arm64) name=linux-arm64-v8a ;;
  *) echo "Unsupported target" >&2; exit 1 ;;
esac
stage=$(mktemp -d)
trap 'rm -r -- "$stage"' EXIT
mkdir -p dist
dest="$PWD/dist/XrayR-$name.zip"
test ! -e "$dest"
go build -mod=readonly -trimpath -ldflags="-s -w -buildid=" -o "$stage/XrayR" .
cp README.md LICENSE MAINTENANCE.md release/config/{dns.json,route.json,custom_outbound.json,custom_inbound.json,rulelist,geoip.dat,geosite.dat} "$stage/"
cp release/config/config.yml.example "$stage/config.yml"
(cd "$stage"; chmod 644 ./*; chmod 755 XrayR; zip -q -X "$dest" ./*)
(cd dist; sha256sum "XrayR-$name.zip" > SHA256SUMS)
