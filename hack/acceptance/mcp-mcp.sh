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
# Plan §7.10: the MCP endpoint is a transport over the same decisions, and the
# two error layers stay apart: a credential problem is HTTP 401, a tool refusal
# is HTTP 200 with isError set.

say "M3: the MCP endpoint"

SESSION_TOKEN=$(load_state m1_token)
[ -n "$SESSION_TOKEN" ] || {
  fail "no session token from M1; run --stage m1 first"
  return 1 2>/dev/null || exit 1
}

call POST /mcp "" '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
assert_eq "401" "$CODE" "a request with no token is refused at the transport"

call POST /mcp "not-a-token" '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
assert_eq "401" "$CODE" "a token that does not verify is refused at the transport"

# initialize and tools/list do not touch the platform: they answer from the
# binary's own catalogue, so a revoked session can still see what it lost.
init=$(mcp_rpc "$SESSION_TOKEN" '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}')
assert_has "kubecube" "$init" "initialize answers the server's identity"

tools=$(mcp_rpc "$SESSION_TOKEN" '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}')
assert_eq "19" "$(printf '%s' "$tools" | jq '.result.tools | length')" "tools/list lists nineteen tools"

# A refused tool is a result, not a transport failure: the caller can read the
# refusal and decide what to ask for next.
refused=$(mcp_tool "$SESSION_TOKEN" get_resource '{"namespace":"shop-staging","apiVersion":"apps/v1","kind":"Deployment","name":"other"}' 3)
assert_has "isError" "$refused" "a refusal is an isError result"
assert_eq "true" "$(printf '%s' "$refused" | jq -r '.result.isError')" "the refusal is marked as an error result"

allowed=$(mcp_tool "$SESSION_TOKEN" get_resource '{"namespace":"shop-staging","apiVersion":"apps/v1","kind":"Deployment","name":"web"}' 4)
assert_has "web" "$allowed" "an allowed read answers through MCP"

# await through MCP is capped at 25 seconds; the transport must not hold a caller
# longer than the platform's own bound.
started=$(date +%s)
mcp_tool "$SESSION_TOKEN" await_request '{"requestId":"pr-does-not-exist","timeoutSeconds":25}' 5 >/dev/null
took=$(($(date +%s) - started))
[ "$took" -le 35 ] && pass "await through MCP respected its bound (took ${took}s)" || fail "await through MCP took ${took}s"
