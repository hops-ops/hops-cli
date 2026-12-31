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
# down     deletes the cluster and FILE. Nothing else. When it cannot, it
#          says so, keeps FILE, and fails: run it again.
#
# --member-role is the role in the member accounts: the providers assume it
# with the credentials file's `[default]`, and `mutations` with the caller's
# own credentials, to read CloudTrail there. Give another one after `--` for
# `mutations` to read through that one instead.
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
# - A connection to the API server may drop on a loaded machine. `hops scan
#   check` makes such a call again for up to 2 minutes, and `up` runs helm
#   up to 3 times (see install_crossplane). Making the cluster is not tried
#   again: kind removes what it could not finish, so run `up` again. `up`
#   with the FILE and --suffix of a cluster that is there goes on with it.
# - Docker may go away in the middle of a run, and then nothing here can
#   stop a provider or delete anything. The cluster comes back when Docker
#   does, with its providers running and the credentials Secret in it. So
#   give it credentials of a session, which end by themselves (`start`
#   warns about keys that do not), and run `down` as soon as Docker is back.
# - Docker has the memory for it. HOW MUCH THAT IS WITH EVERY AWS PROVIDER
#   RUNNING HAS NOT BEEN MEASURED (the scan's demo needs 14 providers). Known:
#   about a hundred activated kinds take 0.5 GB of the API server's memory,
#   and each provider's image is some 240 MB of disk. Look at `docker stats`
#   for the node while the providers start, before trusting a small VM.
set -euo pipefail

CROSSPLANE_CHART_VERSION=2.5.0
PREFIX=hops-scan-check
HOPS=${HOPS:-hops}

die() { echo "scan-check: $*" >&2; exit 1; }

self=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")

# The last word when a cluster may be left with credentials in it.
# $1: what could not be done.
left_behind() {
  {
    echo "scan-check: $1"
    echo "scan-check: ASSUME THE CLUSTER STILL HOLDS THE AWS CREDENTIALS IT WAS GIVEN, if any, and that its providers use them whenever it runs. It comes back when Docker does."
    echo "scan-check: as soon as \`docker ps\` answers, run:"
    printf '  %q down --kubeconfig %q\n' "$self" "$kubeconfig"
  } >&2
}

# within SECONDS COMMAND...: ends the command when it takes longer, and fails.
# Docker that is going away does not always refuse; it may never answer.
within() {
  local left=$1 limit=$1 pid; shift
  "$@" & pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    if [ "$left" -le 0 ]; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
      echo "scan-check: \`$1\` had not ended after ${limit}s" >&2
      return 1
    fi
    sleep 1
    left=$((left - 1))
  done
  wait "$pid"
}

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

# How helm says that its connection dropped, or that the API server could
# not answer just then. Not "context deadline exceeded": that is its own
# --timeout, and another ten minutes would not help.
DROPPED='connection reset by peer|connection refused|: EOF|unexpected EOF|TLS handshake timeout|i/o timeout|client connection lost|unable to handle the request|etcdserver: request timed out'

# `upgrade --install` may be repeated: it installs a release that is not
# there and upgrades one that is, a failed one too. One that helm could not
# even mark as failed stays "in progress", which it refuses: that ends here.
# At most 3 attempts, none begun later than 10 minutes after the first.
install_crossplane() {
  local context=$1 attempt errors="$kubeconfig.helm/errors" began=$SECONDS
  mkdir -p "$kubeconfig.helm"
  for attempt in 1 2 3; do
    # No default activation: `hops scan check install` activates only the
    # managed resource kinds the packages write.
    if helm upgrade --install crossplane crossplane \
      --repo https://charts.crossplane.io/stable --version "$CROSSPLANE_CHART_VERSION" \
      --kubeconfig "$kubeconfig" --kube-context "$context" \
      --namespace crossplane-system --create-namespace \
      --set-json 'provider.defaultActivations=[]' --wait --timeout 10m 2>"$errors"; then
      cat "$errors" >&2
      return 0
    fi
    cat "$errors" >&2
    grep -qE "$DROPPED" "$errors" || return 1
    if [ "$attempt" = 3 ] || [ $((SECONDS - began)) -ge 600 ]; then return 1; fi
    echo "scan-check: helm lost its connection (attempt $attempt of 3); trying again in 10s" >&2
    sleep 10
  done
}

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
  install_crossplane "$context" || die "could not install Crossplane"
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

# Fails unless the providers are stopped and the Secret is gone.
stop() {
  "$HOPS" scan check stop --kubeconfig "$kubeconfig" --context "$context" && return 0
  left_behind "COULD NOT CONFIRM THAT THE PROVIDERS ARE STOPPED AND THE CREDENTIALS SECRET IS GONE from the cluster ${context#kind-} (the reason is above)."
  return 1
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
  trap stop EXIT
  local start=("$HOPS" scan check start "${target[@]}" --output "$output" --credentials "$credentials")
  local role_flags=()
  if [ -n "$member_role" ]; then
    start+=(--member-role "$member_role")
    role_flags=(--principal "$member_role")
    # CloudTrail in the member accounts is read through it too, unless the
    # flags after `--` name a role: `mutations` takes one.
    case " ${mutation_flags[*]-} " in
      *" --member-role "* | *" --member-role="*) ;;
      *) role_flags+=(--member-role "$member_role") ;;
    esac
  fi
  "${start[@]}"
  "$HOPS" scan check cluster "${target[@]}" --output "$output" --settle-minutes "${settle_minutes:-30}" || status=$?
  # Stopped before the window closes: nothing the providers do is after it.
  # Once: it has tried for minutes by itself when it fails.
  stop || { trap - EXIT; exit 1; }
  trap - EXIT
  local ended; ended=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  "$HOPS" scan check mutations --output "$output" --start "$started" --end "$ended" --wait \
    ${regions[@]+"${regions[@]}"} ${role_flags[@]+"${role_flags[@]}"} ${mutation_flags[@]+"${mutation_flags[@]}"} || status=$?
  echo "scan-check: read $output/report/cluster.md and $output/report/mutations.md"
  return "$status"
}

# Deleting the cluster takes the providers and the Secret with it and needs
# only Docker. Stopping them first would need the API server, which is back
# later than Docker is: the credentials would be in use for longer.
down() {
  if [ -s "$kubeconfig" ]; then
    local context copy="$kubeconfig.down"; context=$(own_context)
    # kind takes the context out of the file it is given, and may then fail
    # to delete the node. FILE stays whole until that is done: `down` needs it.
    cp -p "$kubeconfig" "$copy"
    if ! within 300 kind delete cluster --name "${context#kind-}" --kubeconfig "$copy"; then
      rm -f "$copy" "$copy.lock"
      left_behind "THE CLUSTER ${context#kind-} COULD NOT BE DELETED."
      exit 1
    fi
    rm -f "$copy" "$copy.lock"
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
