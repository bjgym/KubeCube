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
# Plan §7.8: a request is a record the caller polls, await is bounded, and the
# same key with the same arguments is answered rather than repeated.

say "M2.5: receipts, bounded await, idempotency"

SESSION_TOKEN=$(load_state m1_token)
[ -n "$SESSION_TOKEN" ] || {
  fail "no session token from M1; run --stage m1 first"
  return 1 2>/dev/null || exit 1
}
SESSION=$(load_state m1_session)

payload=$(jq -nc --arg ns "$KUBECUBE_NAMESPACE" --arg s "$SESSION" \
  '{metadata:{name:"pr-idem",namespace:$ns},spec:{sessionRef:{name:$s,uid:""},namespaces:["shop-staging"],target:{kinds:["v1/ConfigMap"]},tools:["get_resource"],reason:"idempotency check",ttl:"1h",idempotencyKey:"idem-1",argsDigest:"sha256:idem-1"}}')

call POST "/api/v1/cube/agent/permission-requests" "$SESSION_TOKEN" "$payload"
assert_eq "202" "$CODE" "a request is created"
FIRST_ID=$(jget '.requestId' "$BODY")

call POST "/api/v1/cube/agent/permission-requests" "$SESSION_TOKEN" "$payload"
case "$CODE" in
200 | 202)
  pass "a replay with the same arguments answers the recorded request ($CODE)"
  assert_eq "$FIRST_ID" "$(jget '.requestId' "$BODY")" "the replay names the same record"
  ;;
*) fail "a replay with the same arguments answered $CODE" ;;
esac

# The same key with different arguments is a mistake, not a retry: answering 200
# would tell the caller its new arguments were recorded.
other_payload=$(printf '%s' "$payload" | jq -c '.spec.reason="different reason"')
call POST "/api/v1/cube/agent/permission-requests" "$SESSION_TOKEN" "$other_payload"
assert_eq "409" "$CODE" "the same key with different arguments is refused"

call GET "/api/v1/cube/agent/requests/$FIRST_ID" "$SESSION_TOKEN"
assert_eq "200" "$CODE" "a receipt can be read by id"
assert_eq "$FIRST_ID" "$(jget '.requestId' "$BODY")" "the read answers the same record"

# await is a bounded long poll: it may return settled, and it may return the
# phase it found after the timeout, but it may not hold the caller past the
# timeout it was given.
started=$(date +%s)
call POST "/api/v1/cube/agent/requests/$FIRST_ID/await" "$SESSION_TOKEN" '{"timeoutSeconds":2}'
took=$(($(date +%s) - started))
assert_eq "200" "$CODE" "await answers within its timeout"
[ "$took" -le 10 ] && pass "await respected the 2s bound (took ${took}s)" || fail "await took ${took}s for a 2s bound"
case "$(jget '.nextAction' "$BODY")" in
await) assert_ne "" "$(jget '.retryAfterSeconds' "$BODY")" "a still-pending answer says when to ask again" ;;
done) pass "await answered a settled request" ;;
*) fail "await answered neither await nor done" ;;
esac

# A second wait from the same session is refused: one session holds one wait so a
# client that forgot to stop asks again instead of piling up goroutines.
( call POST "/api/v1/cube/agent/requests/$FIRST_ID/await" "$SESSION_TOKEN" '{"timeoutSeconds":5}' ) &
for _ in $(seq 1 20); do
  call POST "/api/v1/cube/agent/requests/$FIRST_ID/await" "$SESSION_TOKEN" '{"timeoutSeconds":5}'
  [ "$CODE" = "429" ] && break
  sleep 0.1
done
wait || true
assert_eq "429" "$CODE" "a second concurrent wait from one session is refused"

call POST "/api/v1/cube/agent/requests/$FIRST_ID/cancel" "$SESSION_TOKEN" '{}'
assert_eq "202" "$CODE" "a pending request can be withdrawn"
assert_eq "Cancelled" "$(jget '.phase' "$BODY")" "the withdrawal is recorded"

call GET "/api/v1/cube/agent/requests" "$SESSION_TOKEN"
assert_eq "200" "$CODE" "the session lists the requests it left behind"
assert_has "$FIRST_ID" "$BODY" "the withdrawn request is in the list"
