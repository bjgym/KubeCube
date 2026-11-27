#!/usr/bin/env bash
#
# Copyright 2021 KubeCube Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# Runs the acceptance stages of the agent surface (plan §7). Each stage only uses
# what its milestone delivered, so a stage that fails says what is missing rather
# than testing a later milestone early.

set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

STAGES="m1 m1.5 m2.5 m2 m3 m4 m5"

usage() {
  cat <<EOF
usage: $0 --stage <stage>|all [--skip-provision]

stages (in order): $STAGES
  m1    group, session, token and the read surface (plan §7.3-7.6)
  m1.5  requests and authorizations (§7.7)
  m2.5  receipts and bounded await (§7.8)
  m2    sandbox write path (§7.9)
  m3    the MCP endpoint (§7.10)
  m4    change requests and landing (§7.11)
  m5    audit (§7.12)
EOF
}

STAGE=""
SKIP_PROVISION=0
while [ $# -gt 0 ]; do
  case "$1" in
  --stage) STAGE="${2:-}"; shift 2 ;;
  --stage=*) STAGE="${1#--stage=}"; shift ;;
  --skip-provision) SKIP_PROVISION=1; shift ;;
  -h | --help) usage; exit 0 ;;
  *)
    usage >&2
    printf '\nunknown argument: %s\n' "$1" >&2
    exit 2
    ;;
  esac
done

case "$STAGE" in
m1 | m1.5 | m2.5 | m2 | m3 | m4 | m5 | all) ;;
"")
  usage >&2
  printf '\n--stage is required\n' >&2
  exit 2
  ;;
*)
  usage >&2
  printf '\nunknown stage: %s\n' "$STAGE" >&2
  exit 2
  ;;
esac

# shellcheck source=mcp-env.sh
. "$HERE/mcp-env.sh"

if [ "$SKIP_PROVISION" -eq 0 ]; then
  ("$HERE/mcp-provision.sh") || {
    say "provisioning is incomplete; fix the list above or pass --skip-provision"
    exit 1
  }
fi

load_state token >/dev/null 2>&1 || true

run_stage() { # file label
  say "stage $2"
  # shellcheck disable=SC1090
  . "$HERE/$1"
}

stage_files() {
  case "$1" in
  m1) echo "mcp-m1.sh" ;;
  m1.5) echo "mcp-perm.sh" ;;
  m2.5) echo "mcp-requests.sh" ;;
  m2) echo "mcp-sandbox.sh" ;;
  m3) echo "mcp-mcp.sh" ;;
  m4) echo "mcp-change.sh" ;;
  m5) echo "mcp-audit.sh" ;;
  esac
}

if [ "$STAGE" = "all" ]; then
  for s in $STAGES; do
    run_stage "$(stage_files "$s")" "$s"
  done
else
  run_stage "$(stage_files "$STAGE")" "$STAGE"
fi

say "summary"
printf 'passed: %d\nfailed: %d\n' "$PASSED" "$FAILED"
[ "$FAILED" -eq 0 ]
