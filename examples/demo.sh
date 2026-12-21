#!/usr/bin/env bash
set -euo pipefail
umask 077
work=$(realpath "$(mktemp -d)")
trap 'rm -rf -- "$work"' EXIT
export GOTOOLCHAIN=local GOWORK=off
export CLAVIRT_DEMO_DIR="$work"
go build -mod=readonly -buildvcs=false -o "$work/clavirtctl" ./cmd/clavirtctl
(cd libvirt-backend && CGO_ENABLED=1 go build -mod=readonly -buildvcs=false -tags libvirt -o "$work/clavirtd" ./cmd/kvmd-libvirt)
if "$work/clavirtd" --auth off --lab-fake-host >"$work/refusal" 2>&1; then
    echo "The daemon accepted an unscoped launch" >&2
    exit 1
fi
grep -q 'Developer Alpha requires' "$work/refusal"
go test -mod=readonly -count=1 -v ./examples -run '^TestDemo$'
test ! -e "$work/demo"
