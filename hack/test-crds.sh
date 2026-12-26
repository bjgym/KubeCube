#!/usr/bin/env bash
# All invocations use a shell function in an isolated subshell.
set -euo pipefail
cd "$(dirname "$0")/.."
script=$(sed 's/\r$//' hack/crds.sh)
kubectl() {
  case "$*" in
    "config current-context") echo sandbox ;;
    "kustomize config/crd") printf 'kind: CustomResourceDefinition\nmetadata:\n  name: tests.example.org\n' ;;
    "--context sandbox get crd "*) echo crd/tests.example.org ;;
    "--context sandbox get tests.example.org "*) [[ ${denied:-} != true ]] || return 1; printf 'a\nb\n' ;;
    "--context sandbox delete -f -"|"--context sandbox apply -f -") echo "WRITE $3" ;;
    *) return 99 ;;
  esac
}
export -f kubectl
check() {
  local rc=0 action=$1 expected=$2 output
  output=$(denied=${denied:-} CONFIRM_CRDS=${CONFIRM_CRDS:-} bash -c 'declare -F kubectl >/dev/null || exit 99
'"$script" isolated "$action") || rc=$?
  [[ $rc == "$expected" ]] || { echo "FAIL $action rc=$rc"; exit 1; }
  if [[ $rc == 0 && $action != plan ]]; then
    [[ $output == *"WRITE $action"* ]]
  else
    [[ $output != *WRITE* ]]
  fi
  [[ $rc == 1 || $output == *instances=2* ]]
}
CONFIRM_CRDS='' check plan 0
CONFIRM_CRDS='' check delete 2
CONFIRM_CRDS=other check apply 2
CONFIRM_CRDS=sandbox check apply 0
CONFIRM_CRDS=sandbox check delete 0
denied=true CONFIRM_CRDS=sandbox check delete 1
echo 'PASS preview, pinned context, confirmation, counts and permission errors'
