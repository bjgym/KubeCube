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
# Plan §7.7: a session asks for scope it does not hold, the request is decided by
# people, and the authorization it produces is what the next read uses.

say "M1.5: permission requests and approvals"

SESSION_TOKEN=$(load_state m1_token)
[ -n "$SESSION_TOKEN" ] || {
  fail "no session token from M1; run --stage m1 first"
  return 1 2>/dev/null || exit 1
}
SESSION=$(load_state m1_session)

request_scope() { # name
  call POST "/api/v1/cube/agent/permission-requests" "$SESSION_TOKEN" \
    "$(jq -nc --arg ns "$KUBECUBE_NAMESPACE" --arg s "$SESSION" \
      --arg key "$1" --arg space "$SPACE" \
      '{metadata:{name:"pr-'"$1"'",namespace:$ns},spec:{sessionRef:{name:$s,uid:""},namespaces:[$space],target:{kinds:["apps/v1/Deployment"]},tools:["get_resource","get_logs"],reason:"read the other deployment",ttl:"1h",idempotencyKey:$key,argsDigest:"sha256:'"$1"'"}}')"
}

PR_PAYLOAD=$(jq -nc --arg ns "$KUBECUBE_NAMESPACE" --arg s "$SESSION" \
  '{metadata:{name:"pr-acceptance",namespace:$ns},spec:{sessionRef:{name:$s,uid:""},namespaces:["shop-staging"],target:{kinds:["apps/v1/Deployment"]},tools:["get_resource","get_logs"],reason:"read the other deployment",ttl:"1h",idempotencyKey:"acceptance-1",argsDigest:"sha256:acceptance-1"}}')
save_state pr_payload "$PR_PAYLOAD"
call POST "/api/v1/cube/agent/permission-requests" "$SESSION_TOKEN" "$PR_PAYLOAD"
assert_eq "202" "$CODE" "asking for scope answers 202 with a receipt"
assert_has "PermissionRequest" "$BODY" "the receipt names the record's kind"
PR_ID=$(jget '.requestId' "$BODY")
assert_ne "" "$PR_ID" "the receipt carries an id to poll"

# The same key and the same arguments answer with the receipt already recorded
# instead of creating a second request.
call POST "/api/v1/cube/agent/permission-requests" "$SESSION_TOKEN" "$PR_PAYLOAD"
case "$CODE" in
200 | 202) pass "a replay with the same arguments answers the recorded request ($CODE)" ;;
*) fail "a replay with the same arguments answered $CODE" ;;
esac

login_token "$REVIEWER_A" "$REVIEWER_A_PASS"
REVIEWER_A_TOKEN="$LOGIN_TOKEN"
login_token "$REVIEWER_B" "$REVIEWER_B_PASS"
REVIEWER_B_TOKEN="$LOGIN_TOKEN"

call POST "/api/v1/cube/permissionrequests/$KUBECUBE_NAMESPACE/$PR_ID/approve" "$REVIEWER_A_TOKEN" '{}'
assert_eq "202" "$CODE" "the first reviewer's approval is accepted"
assert_eq "Pending" "$(jget '.phase' "$BODY")" "one approval of two leaves the request pending"

call POST "/api/v1/cube/permissionrequests/$KUBECUBE_NAMESPACE/$PR_ID/approve" "$REVIEWER_A_TOKEN" '{}'
assert_eq "409" "$CODE" "the same reviewer cannot approve twice"

call POST "/api/v1/cube/permissionrequests/$KUBECUBE_NAMESPACE/$PR_ID/approve" "$REVIEWER_B_TOKEN" '{}'
assert_eq "202" "$CODE" "the second reviewer's approval is accepted"

for _ in $(seq 1 20); do
  call GET "/api/v1/cube/agent/requests/$PR_ID" "$SESSION_TOKEN"
  phase=$(jget '.phase' "$BODY")
  [ "$phase" = "Approved" ] && break
  sleep 1
done
assert_eq "Approved" "$phase" "the controller approves once the ledger is complete"
GRANT=$(jget '.grantRef.name' "$BODY")
assert_ne "" "$GRANT" "the receipt names the authorization the approval produced"

call POST "/api/v1/cube/agent/requests/$PR_ID/await" "$SESSION_TOKEN" '{"timeoutSeconds":5}'
assert_eq "200" "$CODE" "await answers a settled request"
assert_eq "done" "$(jget '.nextAction' "$BODY")" "a settled request answers done"

call GET "/api/v1/cube/agent/resources/$SPACE/deployments/other?apiVersion=apps/v1" "$SESSION_TOKEN"
assert_eq "200" "$CODE" "the approved scope is now readable"

call GET "/api/v1/cube/agent/permissions" "$SESSION_TOKEN"
assert_eq "200" "$CODE" "the session lists its authorizations"
assert_has "$GRANT" "$BODY" "the new authorization is in the list"

# A write tool may not be requested: approval widens what a session reads.
call POST "/api/v1/cube/agent/permission-requests" "$SESSION_TOKEN" \
  "$(jq -nc --arg ns "$KUBECUBE_NAMESPACE" --arg s "$SESSION" --arg space "$SPACE" \
    '{metadata:{name:"pr-write-tool",namespace:$ns},spec:{sessionRef:{name:$s,uid:""},namespaces:[$space],target:{},tools:["sandbox_apply"],reason:"apply",ttl:"1h",idempotencyKey:"write-tool",argsDigest:"sha256:write"}}')"
assert_eq "400" "$CODE" "asking for a write tool is refused"

save_state m1.5_grant "$GRANT"
