#!/usr/bin/env bash
# The disposable control plane `hops scan check` runs against, and the whole
# final check in one command.
#
#   scan-check.sh up      --kubeconfig FILE --output SCAN_DIR [--suffix NAME]
#                         [--packages-dir DIR] [--package DIR]...
#   scan-check.sh offline --kubeconfig FILE --output SCAN_DIR [--settle-minutes N]
#   scan-check.sh run     --kubeconfig FILE --output SCAN_DIR --credentials FILE
#                         [--member-role NAME] [--region REGION]... [--since TIME]
#                         [--settle-minutes N] [-- <flags of `hops scan check mutations`>]
#   scan-check.sh check   everything `up` and `run` take: both, one after the other
#   scan-check.sh down    --kubeconfig FILE
#
# up       makes the kind cluster, installs Crossplane and what the scan's XRs
#          need, with every provider controller stopped. Reaches no AWS.
# offline  applies the scan's manifests and checks what Crossplane composes,
#          with no provider running. Reaches no AWS.
# run      applies, starts the AWS providers with the credentials given, lets
#          them observe, checks the cluster, stops them, and asks CloudTrail
#          for writes since TIME (default: the moment `run` began; pass the
#          time the scan began, as YYYY-MM-DDTHH:MM:SSZ, to cover the scan too).
# down     deletes the cluster and FILE. Nothing else.
#
# A write is the scan's or the check's by who made it: the scan's caller,
# the scan's and the check's session names, the role in --member-role, and
# the access keys in the credentials file, whose ids (never the secret
# parts) `start` adds to SCAN_DIR/report/check-starts.json with the accounts
# it had credentials for. A write by anyone else with a provider's user
# agent is another control plane's: listed, not counted.
#
# The credentials file is an AWS credentials file: `[default]` for the
# account the scan ran in (the management account), `[<account id>]` for a
# member account. Without `[default]` the run is without the management
# account: its resources are reported as not checked, and the figure says
# how many could be.
#
# Assumptions, and what breaks them:
# - The machine's current kube context is somebody's production cluster. So
#   nothing here reads or writes ~/.kube/config or $KUBECONFIG: every kind,
#   helm, kubectl and hops call names FILE, a kubeconfig this script creates
#   and that holds one context, `kind-hops-scan-check-<suffix>`. A FILE that
#   is the default kubeconfig, or holds any other context, is refused before
#   anything runs. `hops scan check` refuses the same on its own.
# - `kind`, `helm`, `kubectl`, `docker` and `hops` (or HOPS=<binary>) are on
#   PATH, and the kind node can pull from xpkg.crossplane.io.
# - One single-node kind cluster. Everything this creates in Docker is the
#   node container and the network kind makes for the cluster
#   `hops-scan-check-<suffix>` (the network `kind` is shared by every kind
#   cluster and is left alone); `down` deletes that cluster and FILE, and
#   nothing else. No image is built. kind pulls its node image if the
#   machine does not have it; `down` leaves that image.
# - `run` is the only part that reaches AWS, and only through `hops scan
#   check start` (the providers, with the credentials in --credentials) and
#   `hops scan check mutations` (CloudTrail, read-only, with the caller's own
#   AWS CLI credentials and the flags after `--`). The credentials file is
#   handed to `hops` by path and never printed. When `run` ends, however
#   it ends, the providers are stopped and the Secret made from that file
#   is deleted from the cluster.
set -euo pipefail

CROSSPLANE_CHART_VERSION=2.5.0
PREFIX=hops-scan-check
HOPS=${HOPS:-hops}

die() { echo "scan-check: $*" >&2; exit 1; }

kubeconfig="" suffix="" output="" credentials="" member_role="" since="" settle_minutes=""
packages=() regions=() mutation_flags=()

command=${1:-}; shift || true
while [ $# -gt 0 ]; do
  case "$1" in
    --kubeconfig) kubeconfig=$2; shift 2 ;;
    --suffix) suffix=$2; shift 2 ;;
    --packages-dir) packages+=(--packages-dir "$2"); shift 2 ;;
    --package) packages+=(--package "$2"); shift 2 ;;
    --output) output=$2; shift 2 ;;
    --credentials) credentials=$2; shift 2 ;;
    --member-role) member_role=$2; shift 2 ;;
    --region) regions+=(--region "$2"); shift 2 ;;
    --since) since=$2; shift 2 ;;
    --settle-minutes) settle_minutes=$2; shift 2 ;;
    --) shift; mutation_flags=("$@"); break ;;
    *) die "unknown argument $1" ;;
  esac
done

[ -n "$kubeconfig" ] || die "--kubeconfig FILE is required: a file of its own, never the default kubeconfig"
case "$kubeconfig" in /*) ;; *) die "--kubeconfig must be an absolute path" ;; esac
# The default kubeconfig, however it is spelled.
default_config="$HOME/.kube/config"
if [ -e "$kubeconfig" ] && [ -e "$default_config" ] && [ "$kubeconfig" -ef "$default_config" ]; then
  die "$kubeconfig is the default kubeconfig; give this check a file of its own"
fi
[ "$kubeconfig" != "$default_config" ] || die "$kubeconfig is the default kubeconfig; give this check a file of its own"
# Nothing below may fall back to another kubeconfig.
export KUBECONFIG="$kubeconfig"

# The one context of FILE, which must be this harness's own.
own_context() {
  [ -s "$kubeconfig" ] || die "$kubeconfig does not exist; run: scan-check.sh up --kubeconfig $kubeconfig ..."
  local contexts
  contexts=$(kubectl --kubeconfig "$kubeconfig" config get-contexts -o name) || die "cannot read $kubeconfig"
  [ "$(printf '%s\n' "$contexts" | grep -c .)" = 1 ] || die "$kubeconfig holds more than one context; refusing to guess"
  case "$contexts" in
    kind-$PREFIX-*) printf '%s' "$contexts" ;;
    *) die "context \`$contexts\` in $kubeconfig is not one this harness made (kind-$PREFIX-*)" ;;
  esac
}

need_output() { [ -f "$output/report/report.json" ] || die "--output SCAN_DIR is required: a directory \`hops scan\` wrote"; }

up() {
  need_output
  suffix=${suffix:-$(date +%H%M%S)}
  local cluster="$PREFIX-$suffix"
  local context="kind-$cluster"
  if [ -s "$kubeconfig" ]; then
    [ "$(own_context)" = "$context" ] || die "$kubeconfig already holds $(own_context); pass --suffix with its name, or another file"
  else
    mkdir -p "$(dirname "$kubeconfig")"
    kind create cluster --name "$cluster" --kubeconfig "$kubeconfig" --wait 180s
  fi
  [ "$(own_context)" = "$context" ] || die "kind did not write $context into $kubeconfig"
  # Helm's own files stay beside the kubeconfig, not in the user's home.
  export HELM_CACHE_HOME="$kubeconfig.helm/cache" HELM_CONFIG_HOME="$kubeconfig.helm/config" HELM_DATA_HOME="$kubeconfig.helm/data"
  # No default activation: `hops scan check install` activates only the
  # managed resource kinds the packages write.
  helm upgrade --install crossplane crossplane \
    --repo https://charts.crossplane.io/stable --version "$CROSSPLANE_CHART_VERSION" \
    --kubeconfig "$kubeconfig" --kube-context "$context" \
    --namespace crossplane-system --create-namespace \
    --set-json 'provider.defaultActivations=[]' --wait --timeout 10m
  # ${a[@]+...}: an empty array is unbound to bash 3.2 under `set -u`.
  "$HOPS" scan check install --kubeconfig "$kubeconfig" --context "$context" --output "$output" ${packages[@]+"${packages[@]}"}
  echo "scan-check: $context is ready; kubeconfig $kubeconfig"
}

offline() {
  need_output
  local context; context=$(own_context)
  local status=0
  "$HOPS" scan check apply --kubeconfig "$kubeconfig" --context "$context" --output "$output" || status=$?
  "$HOPS" scan check cluster --kubeconfig "$kubeconfig" --context "$context" --output "$output" \
    --settle-minutes "${settle_minutes:-5}" || status=$?
  echo "scan-check: read $output/report/apply.md and $output/report/cluster.md"
  return "$status"
}

run() {
  need_output
  # Not local: the EXIT trap below reads it after this function is gone.
  context=$(own_context)
  [ -f "$credentials" ] || die "--credentials FILE is required"
  local target=(--kubeconfig "$kubeconfig" --context "$context")
  local started=${since:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}
  local status=0
  "$HOPS" scan check apply "${target[@]}" --output "$output" || status=$?
  # Whatever happens from here, the providers do not stay up.
  trap '"$HOPS" scan check stop --kubeconfig "$kubeconfig" --context "$context" || echo "scan-check: COULD NOT STOP THE PROVIDERS; run: scan-check.sh down --kubeconfig $kubeconfig" >&2' EXIT
  local start=("$HOPS" scan check start "${target[@]}" --output "$output" --credentials "$credentials")
  local principals=()
  if [ -n "$member_role" ]; then
    start+=(--member-role "$member_role")
    principals=(--principal "$member_role")
  fi
  "${start[@]}"
  "$HOPS" scan check cluster "${target[@]}" --output "$output" --settle-minutes "${settle_minutes:-30}" || status=$?
  # Stopped before the window closes: nothing the providers do is after it.
  "$HOPS" scan check stop "${target[@]}"
  trap - EXIT
  local ended; ended=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  "$HOPS" scan check mutations --output "$output" --start "$started" --end "$ended" --wait \
    ${regions[@]+"${regions[@]}"} ${principals[@]+"${principals[@]}"} ${mutation_flags[@]+"${mutation_flags[@]}"} || status=$?
  echo "scan-check: read $output/report/cluster.md and $output/report/mutations.md"
  return "$status"
}

down() {
  if [ -s "$kubeconfig" ]; then
    local context; context=$(own_context)
    kind delete cluster --name "${context#kind-}" --kubeconfig "$kubeconfig"
  fi
  rm -rf "$kubeconfig" "$kubeconfig.helm" "$kubeconfig.lock"
}

case "$command" in
  up) up ;;
  offline) offline ;;
  run) run ;;
  check) up; run ;;
  down) down ;;
  *) die "usage: scan-check.sh up|offline|run|check|down --kubeconfig FILE ... (see the head of this file)" ;;
esac
