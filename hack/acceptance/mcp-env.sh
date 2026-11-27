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
# Shared helpers for the agent surface acceptance scripts (plan §7.0).
#
# These scripts talk to a running pivot and a real member cluster. They are not
# run by CI and CI cannot fake them: a fake cluster would pass while the two
# things that actually break - the impersonated write and the owner's RBAC -
# stayed untested. What is checked locally is that this file parses and that its
# own assertions work: `bash mcp-env.sh --self-test`.

set -euo pipefail

STATE_DIR="${STATE_DIR:-/tmp/mcp-acceptance}"
PIVOT="${PIVOT:-https://localhost:30443}"
PIVOT_KUBECONFIG="${PIVOT_KUBECONFIG:-$HOME/.kube/config}"
MEMBER_KUBECONFIG="${MEMBER_KUBECONFIG:-}"
KUBECUBE_NAMESPACE="${KUBECUBE_NAMESPACE:-kubecube-system}"
MEMBER_CLUSTER="${MEMBER_CLUSTER:-member-local}"
TENANT="${TENANT:-digital-retail}"
PROJECT="${PROJECT:-online-business}"
SPACE="${SPACE:-shop-staging}"
SPACE2="${SPACE2:-shop-staging-2}"
LOGIN_USER="${LOGIN_USER:-admin}"
LOGIN_PASS="${LOGIN_PASS:-Admin@123}"
REVIEWER_A="${REVIEWER_A:-reviewer-a}"
REVIEWER_A_PASS="${REVIEWER_A_PASS:-ReviewerA@123}"
REVIEWER_B="${REVIEWER_B:-reviewer-b}"
REVIEWER_B_PASS="${REVIEWER_B_PASS:-ReviewerB@123}"
OWNER_USER="${OWNER_USER:-alice}"
MCP_SMOKE_IMAGE="${MCP_SMOKE_IMAGE:-busybox:1.36}"
CURL_MAX="${CURL_MAX:-30}"

PASSED=0
FAILED=0

mkdir -p "$STATE_DIR"

say() { printf '\n== %s\n' "$*"; }

pass() {
  PASSED=$((PASSED + 1))
  printf 'PASS %s\n' "$*"
}

fail() {
  FAILED=$((FAILED + 1))
  printf 'FAIL %s\n' "$*" >&2
  return 1
}

assert_eq() { # want got message
  if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (want $1, got $2)"; fi
}

assert_ne() { # unwanted got message
  if [ "$1" != "$2" ]; then pass "$3"; else fail "$3 (both $1)"; fi
}

assert_has() { # needle haystack message
  case "$2" in
  *"$1"*) pass "$3" ;;
  *) fail "$3 (missing $1 in $2)" ;;
  esac
}

save_state() { # key value
  printf '%s' "$2" >"$STATE_DIR/$1"
}

load_state() { # key [default]
  if [ -f "$STATE_DIR/$1" ]; then cat "$STATE_DIR/$1"; else printf '%s' "${2:-}"; fi
}

# call answers "CODE BODY" for one HTTP request against the pivot.
#
# The token is passed as a header rather than a query parameter: the members
# proxy logs the URL, and a credential in a URL is a credential in every log.
call() { # method path [token] [body]
  local method="$1" path="$2" token="${3:-}" body="${4:-}"
  local args=(-sS -o "$STATE_DIR/body.json" -w '%{http_code}' -X "$method" -m "$CURL_MAX")
  [ -n "$token" ] && args+=(-H "Authorization: Bearer $token")
  [ -n "$body" ] && args+=(-H 'Content-Type: application/json' -d "$body")
  CODE=$(curl "${args[@]}" "$PIVOT$path" 2>"$STATE_DIR/curl.err" || true)
  BODY=$(cat "$STATE_DIR/body.json" 2>/dev/null || true)
}

jget() { # query payload
  printf '%s' "$2" | jq -r "$1 // empty" 2>/dev/null || true
}

jget_opt() { # query payload default
  local value
  value=$(printf '%s' "$2" | jq -r "$1 // empty" 2>/dev/null || true)
  if [ -n "$value" ]; then printf '%s' "$value"; else printf '%s' "$3"; fi
}

jlen() { printf '%s' "$1" | jq -r 'if type=="array" then length else (.items|length) end' 2>/dev/null || echo 0; }

# mcp_rpc answers one JSON-RPC call against the MCP endpoint, which is a stream
# of server-sent events: the answer is the first `data:` line.
mcp_rpc() { # token body
  local token="$1" body="$2"
  curl -sS -m "$CURL_MAX" -X POST "$PIVOT/mcp" \
    -H "Authorization: Bearer $token" \
    -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' \
    -d "$body" >"$STATE_DIR/mcp.out" 2>"$STATE_DIR/curl.err" || true
  sed -n 's/^data: //p' "$STATE_DIR/mcp.out" | head -n1
}

# mcp_tool calls one tool and prints its result payload.
mcp_tool() { # token name args-json [request-id]
  local token="$1" name="$2" args="${3:-{\}}" id="${4:-1}"
  local payload
  payload=$(jq -nc --arg n "$name" --argjson a "$args" --arg id "$id" \
    '{jsonrpc:"2.0",id:$id,method:"tools/call",params:{name:$n,arguments:$a}}')
  mcp_rpc "$token" "$payload"
}

login_token() { # user password -> token, saved as LOGIN_TOKEN
  call POST /api/v1/cube/login "" "$(jq -nc --arg n "$1" --arg p "$2" '{name:$n,password:$p,loginType:"normal"}')"
  local token
  token=$(jget '.data.token' "$BODY")
  [ -n "$token" ] || fail "login as $1 answered $CODE without a token: $BODY"
  LOGIN_TOKEN="$token"
  save_state "token-$1" "$token"
}

first_id() { # payload -> the first item's name
  printf '%s' "$1" | jq -r '.items[0].metadata.name // .items[0].name // empty' 2>/dev/null || true
}

self_test() {
  local tmp
  tmp=$(mktemp -d)
  STATE_DIR="$tmp"

  save_state k "v"
  assert_eq "v" "$(load_state k)" "state round-trips through a file"
  assert_eq "d" "$(load_state missing d)" "a missing key answers its default"

  assert_eq "a" "a" "assert_eq accepts an equal pair"
  if assert_eq "a" "b" "assert_eq is expected to refuse this" 2>/dev/null; then
    fail "assert_eq accepted a mismatched pair"
  else
    # The refusal above is what the test asserts, so it must not count as a
    # failure of the run.
    PASSED=$((PASSED - 1))
    FAILED=$((FAILED - 1))
    pass "assert_eq refuses a mismatched pair"
  fi

  assert_ne "a" "b" "assert_ne accepts a different pair"
  assert_has "inner" "outer inner outer" "assert_has finds a substring"

  local payload='{"a":{"b":"c"},"items":[1,2,3]}'
  assert_eq "c" "$(jget '.a.b' "$payload")" "jget reads a nested field"
  assert_eq "" "$(jget '.a.missing' "$payload")" "jget answers empty for a missing field"
  assert_eq "fallback" "$(jget_opt '.a.missing' "$payload" fallback)" "jget_opt answers its default"
  assert_eq "3" "$(jlen "$payload")" "jlen counts an envelope's items"

  rm -rf "$tmp"
  printf '\nself-test: %d passed, %d failed\n' "$PASSED" "$FAILED"
  [ "$FAILED" -eq 0 ]
}

if [ "${1:-}" = "--self-test" ]; then
  self_test
  exit $?
fi
