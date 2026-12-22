#!/usr/bin/env bash
#
# Copyright 2021 KubeCube Authors
# SPDX-License-Identifier: LicenseRef-MITC
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# Claude Restriction: The Software, in whole or in part, may not be used,
# directly or indirectly, by Claude or any Anthropic AI model, assistant, agent,
# product, or service (including Claude, Claude Code, Claude.ai, and the
# Anthropic API), including for training, fine-tuning, evaluation, inference,
# code generation, or analysis. Any such use is expressly prohibited.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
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
# The console's HTTPS NodePort. `/mcp` is served through the console's nginx, so
# this is the only address that reaches it; the cube NodePort (30443) serves the
# platform API and answers 404 for /mcp. An install without TLS publishes the
# console on 30080 - set PIVOT to that when `frontend.tls.enabled` is false.
PIVOT="${PIVOT:-https://localhost:30444}"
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
MCP_SMOKE_IMAGE="${MCP_SMOKE_IMAGE:-docker-hub.gitee.work/gitee-test/busybox:1.36}"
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
# call_args is the argument list one call would use. It exists so the self-test
# can assert on how a request is made (-k, the header, the body) without a
# cluster to make it against.
call_args() { # method path [token] [body]
  local method="$1" path="$2" token="${3:-}" body="${4:-}"
  # -k is not a convenience: a fresh install serves a self-signed certificate,
  # so a call that verifies fails at the TLS handshake on the deployment the
  # scripts are meant to check.
  printf '%s\n' -sS -k -o "$STATE_DIR/body.json" -w '%{http_code}' -X "$method" -m "$CURL_MAX"
  [ -n "$token" ] && printf '%s\n' -H "Authorization: Bearer $token"
  [ -n "$body" ] && printf '%s\n' -H 'Content-Type: application/json' -d "$body"
  printf '%s\n' "$PIVOT$path"
}

call() { # method path [token] [body]
  local method="$1" path="$2" token="${3:-}" body="${4:-}" args=()
  while IFS= read -r line; do args+=("$line"); done < <(call_args "$method" "$path" "$token" "$body")
  # The cookie header the login answered with travels on later calls when the
  # platform issued one; scripts run as different users, so each call carries
  # its own token rather than a shared jar.
  CODE=$(curl "${args[@]}" 2>"$STATE_DIR/curl.err" || true)
  BODY=$(cat "$STATE_DIR/body.json" 2>/dev/null || true)
}

# bearer_of_cookie reads the bearer out of the login response's Set-Cookie.
#
# The platform answers a login with a user object and puts the credential in the
# cookie header; it does not put a token in the body. Reading the body is what
# made the first step of every script fail.
bearer_of_cookie() { # set-cookie-value
  local value="$1"
  [ -n "$value" ] || return 0
  value="${value#*Authorization=}"
  value="${value%%;*}"
  # The header is percent-encoded by the platform; the space between the scheme
  # and the credential arrives as %20.
  value="${value//%20/ }"
  printf '%s' "$value"
}

# mcp_answer_of reads one answer from /mcp.
#
# The endpoint answers JSON. A proxy in front of it may wrap the answer in an
# event stream, so a `data:` line is unwrapped when one is present; parsing only
# `data:` lines is what made every tool call answer empty against a deployment
# that speaks JSON.
mcp_answer_of() { # raw answer
  local raw="$1"
  [ -n "$raw" ] || return 0
  case "$raw" in
  "data: "*) printf '%s' "${raw#data: }" ;;
  *) printf '%s' "$raw" ;;
  esac
}

# member_body is what declaring a member sends: a reference, not a manifest.
member_body() { # apiVersion kind name
  jq -nc --arg av "$1" --arg k "$2" --arg n "$3" '{apiVersion:$av, kind:$k, name:$n}'
}

# session_create_path is where a session is created. Sessions hang under their
# group; the platform has no cluster-level route that creates one.
session_create_path() { # namespace group
  printf '/api/v1/cube/resourcegroups/%s/%s/sessions' "$1" "$2"
}

jget() { # query payload
  printf '%s' "$2" | jq -r "$1 // empty" 2>/dev/null || true
}

jget_opt() { # query payload default
  local value
  value=$(printf '%s' "$2" | jq -r "$1 // empty" 2>/dev/null || true)
  if [ -n "$value" ]; then printf '%s' "$value"; else printf '%s' "$3"; fi
}

# jlen counts what a list endpoint answered.
#
# Three envelopes are in use and a script that assumes one of them reads zero
# from the other two: the platform's own lists answer `items`, the audit service
# answers `Events`, and a bare array answers itself. The first one present wins,
# which is the same choice the console's clients make.
jlen() {
  printf '%s' "$1" | jq -r '
    if type == "array" then length
    elif has("items") then (.items | length)
    elif has("Events") then (.Events | length)
    else 0 end' 2>/dev/null || echo 0
}

# mcp_rpc answers one JSON-RPC call against the MCP endpoint.
#
# The endpoint answers JSON. A proxy in front of it may wrap the answer in an
# event stream, so the first `data:` line is unwrapped when there is one and the
# body is read as it arrived when there is not.
mcp_rpc() { # token body
  local token="$1" body="$2"
  curl -sS -k -m "$CURL_MAX" -X POST "$PIVOT/mcp" \
    -H "Authorization: Bearer $token" \
    -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' \
    -d "$body" >"$STATE_DIR/mcp.out" 2>"$STATE_DIR/curl.err" || true
  mcp_answer_of "$(head -n1 "$STATE_DIR/mcp.out")"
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
  local method="$1"
  # The cookie is what carries the credential, so the request has to be made
  # with the header visible rather than with the body alone.
  local args=()
  while IFS= read -r line; do args+=("$line"); done < <(call_args POST /api/v1/cube/login "" \
    "$(jq -nc --arg n "$1" --arg p "$2" '{name:$n,password:$p,loginType:"normal"}')")
  local headers="$STATE_DIR/headers.txt"
  CODE=$(curl "${args[@]}" -D "$headers" 2>"$STATE_DIR/curl.err" || true)
  BODY=$(cat "$STATE_DIR/body.json" 2>/dev/null || true)
  local token
  token=$(bearer_of_cookie "$(sed -n 's/^Set-Cookie: /set-cookie: /i' "$headers" | tr -d '\r' | sed -n 's/^set-cookie: *//p' | grep -i '^Authorization=' | head -n1)")
  [ -n "$token" ] || fail "login as $1 answered $CODE without a bearer cookie: $BODY"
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
  assert_eq "2" "$(jlen '{"Total":2,"Events":[{},{}]}')" "jlen counts the audit service's events"

  # The console is what an operator reaches, and it is published on its own
  # NodePort. Answering the cube port instead makes every script fail on a
  # self-signed certificate against a service that does not serve `/mcp`.
  case "$PIVOT" in
  *:30443) fail "PIVOT defaults to the cube NodePort; the console and /mcp are on 30444" ;;
  *) pass "PIVOT defaults to the console's entry point" ;;
  esac

  # A self-signed certificate is the normal state of a real install, so every
  # call has to tolerate it. Asserted on the argument list rather than by making
  # a request: the check must work with no cluster behind it.
  local probe
  probe=$(call_args POST /x "" "" | tr '\n' ' ')
  assert_has "-k" "$probe" "every call tolerates a self-signed certificate"

  # The platform answers a login with a Set-Cookie header and a user object; it
  # does not put the token in the body. Reading the body is what made every
  # script fail at its first step.
  assert_eq "Bearer abc" \
    "$(bearer_of_cookie 'Authorization=Bearer%20abc; Path=/; HttpOnly')" \
    "a bearer is read from the login cookie"

  # /mcp answers JSON, not a stream: parsing `data:` lines yields an empty
  # answer and every tool call looks like a failure.
  assert_eq '{"jsonrpc":"2.0","id":1}' \
    "$(mcp_answer_of '{"jsonrpc":"2.0","id":1}')" \
    "an MCP answer is read as JSON"
  assert_eq '{"jsonrpc":"2.0","id":1}' \
    "$(mcp_answer_of 'data: {"jsonrpc":"2.0","id":1}')" \
    "an event-stream answer is still readable, for a proxy that wraps one"

  # The declaration body the platform accepts is three fields, not one nested
  # array; sending the wrong shape answers 400 and the group is never declared.
  assert_eq '{"apiVersion":"apps/v1","kind":"Deployment","name":"web"}' \
    "$(member_body apps/v1 Deployment web)" \
    "a member declaration carries apiVersion, kind and name"

  # A session is created under its group. The platform has no route that creates
  # one at the cluster level.
  assert_eq "/api/v1/cube/resourcegroups/shop-staging/shop-web/sessions" \
    "$(session_create_path shop-staging shop-web)" \
    "a session is created under its resource group"

  rm -rf "$tmp"
  printf '\nself-test: %d passed, %d failed\n' "$PASSED" "$FAILED"
  [ "$FAILED" -eq 0 ]
}

if [ "${1:-}" = "--self-test" ]; then
  self_test
  exit $?
fi
