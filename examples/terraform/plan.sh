#!/usr/bin/env bash
# Run from the repository root. No backend, remote registry or apply.
set -euo pipefail
umask 077
work=$(realpath "$(mktemp -d)")
trap 'rm -rf -- "$work"' EXIT

case $# in
  0) version=0.0.0 ;; # Local development build only.
  2) version=$2; [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ;;
  *) echo 'usage: plan.sh [provider-binary version]' >&2; exit 2 ;;
esac
mirror="$work/plugins/registry.terraform.io/glebvmx/clavirt/$version"
target="$mirror/$(go env GOHOSTOS)_$(go env GOHOSTARCH)"
mkdir -p "$target" "$work/plan"
plugin="$target/terraform-provider-clavirt_v$version"
if [[ $# == 2 ]]; then
  install -m 700 "$1" "$plugin"
else
  (cd terraform-provider-clavirt && CGO_ENABLED=0 go build -mod=readonly -buildvcs=false -o "$plugin" .)
fi

cp examples/terraform/*.tf "$work/plan/"
cd "$work/plan"
# The provider expects one nonempty line. No real credential is used.
printf '%s\n' 'offline-example-only' > offline.fixture
tf() {
  env -i PATH="$PATH" HOME="$work" CHECKPOINT_DISABLE=1 TF_IN_AUTOMATION=1 TF_INPUT=0 terraform "$@"
}
tf fmt -check -diff
tf init -backend=false -plugin-dir="$work/plugins" -no-color
tf validate -no-color
tf plan -refresh=false -lock=false -no-color -out=example.plan
tf show -json example.plan | python3 -c '
import json, sys
changes = json.load(sys.stdin)["resource_changes"]
expected = {
    "clavirt_vpc.demo", "clavirt_subnet.apps", "clavirt_subnet.db",
    "clavirt_nat_gateway.outbound", "clavirt_security_group.apps", "clavirt_alb.web",
    "clavirt_managed_postgresql.app", "clavirt_managed_postgresql_user.reports",
    "clavirt_managed_postgresql_database.reports",
}
if {c["address"] for c in changes} != expected or any(c["change"]["actions"] != ["create"] for c in changes):
    sys.exit("unexpected resources or actions in offline plan")
print("Verified 9 proposed resources. Nothing applied.")
'
