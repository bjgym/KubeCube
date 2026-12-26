#!/usr/bin/env bash
# Operate on the checked-in Kustomization only, never regenerate source files.
set -euo pipefail
case "$#:${1:-}" in
  1:apply|1:delete|1:plan) ;;
  *) echo 'Usage: bash hack/crds.sh plan|apply|delete' >&2; exit 2 ;;
esac
ctx=$(kubectl config current-context)
[[ -n $ctx ]] || { echo 'Select a Kubernetes context first.' >&2; exit 2; }
echo "Context=$ctx action=$1. Deleting a CRD deletes every instance across all namespaces."
k=(kubectl --context "$ctx")
manifest=$(kubectl kustomize config/crd)
# Kustomize emits YAML with metadata.name indented by two spaces.
types=$(awk '
  /^---/ {meta=0; kind=""}
  /^kind:/ {kind=$2}
  /^[^ ]/ {meta=($1=="metadata:")}
  meta && /^  name: / && kind=="CustomResourceDefinition" {print $2}
' <<< "$manifest")
[[ -n $types ]] || { echo 'No CRDs rendered from config/crd.' >&2; exit 1; }
while read -r name; do
  [[ $name =~ ^[a-z0-9.-]+$ ]] || exit 1
  found=$("${k[@]}" get crd "$name" --ignore-not-found -o name)
  count=0
  if [[ -n $found ]]; then
    objects=$("${k[@]}" get "$name" --all-namespaces -o name)
    count=$(awk 'NF{n++} END{print n+0}' <<< "$objects")
  fi
  echo "$name instances=$count"
done <<< "$types"
[[ $1 != plan ]] || exit 0
if [[ ${CONFIRM_CRDS:-} != "$ctx" ]]; then
  echo 'Preview only. Back up all affected data, set CONFIRM_CRDS to the reviewed context and rerun.' >&2
  exit 2
fi
"${k[@]}" "$1" -f - <<< "$manifest"
