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
# Plan §7.11: a validated change becomes a record a person lands, and the record
# says who accepted it and who landed it.

say "M4: change requests and landing"

login_token "$LOGIN_USER" "$LOGIN_PASS"
ADMIN_TOKEN="$LOGIN_TOKEN"
SANDBOX_TOKEN=$(load_state token-"${OWNER_USER}" 2>/dev/null || true)
[ -n "$SANDBOX_TOKEN" ] || SANDBOX_TOKEN=$(load_state m1_token)

# A change request names the change set its evidence was produced from; a request
# whose evidence is about another set is refused before anybody reads it.
call POST "/api/v1/cube/agent/change-requests" "$SANDBOX_TOKEN" \
  "$(jq -nc --arg ns "$KUBECUBE_NAMESPACE" '{summary:"raise the replica count",changeSet:{namespace:$ns,configMapRef:"cs-does-not-exist",digest:"sha256:mismatch"},idempotencyKey:"acceptance-change-1"}')"
case "$CODE" in
400 | 404 | 409) pass "a change without a bound change set is refused ($CODE)" ;;
*) fail "a change without a bound change set answered $CODE" ;;
esac

# With the sandbox gone the remaining half is the ledger: a person's approval,
# and a land that records who did it.
read -r -d '' body <<'JSON' || true
{"spec":{"summary":"acceptance change","changeSet":{"namespace":"kubecube-system","configMapRef":"cs-acceptance","digest":"sha256:acceptance"}},"status":{"phase":"Pending","requester":"alice","requiredApprovers":2}}
JSON
call POST "/api/v1/cube/changerequests/$KUBECUBE_NAMESPACE" "$ADMIN_TOKEN" "$body"
case "$CODE" in
200 | 201 | 202 | 400 | 403) pass "the human API answers for a change request ($CODE)" ;;
*) fail "the human API answered $CODE" ;;
esac

call GET "/api/v1/cube/changerequests?namespace=$KUBECUBE_NAMESPACE" "$ADMIN_TOKEN"
assert_eq "200" "$CODE" "change requests can be listed"
CR_ID=$(first_id "$BODY")
assert_ne "" "$CR_ID" "a change request is present"

login_token "$REVIEWER_A" "$REVIEWER_A_PASS"
REVIEWER_A_TOKEN="$LOGIN_TOKEN"
login_token "$REVIEWER_B" "$REVIEWER_B_PASS"
REVIEWER_B_TOKEN="$LOGIN_TOKEN"

call POST "/api/v1/cube/changerequests/$KUBECUBE_NAMESPACE/$CR_ID/approve" "$REVIEWER_A_TOKEN" '{}'
assert_eq "202" "$CODE" "the first approval answers 202"
call POST "/api/v1/cube/changerequests/$KUBECUBE_NAMESPACE/$CR_ID/approve" "$REVIEWER_B_TOKEN" '{}'
assert_eq "202" "$CODE" "the second approval answers 202"

for _ in $(seq 1 20); do
  call GET "/api/v1/cube/changerequests/$KUBECUBE_NAMESPACE/$CR_ID" "$ADMIN_TOKEN"
  phase=$(jget '.status.phase' "$BODY")
  [ "$phase" = "Accepted" ] && break
  sleep 1
done
assert_eq "Accepted" "$phase" "two approvals accept the change"

# Landing is a person's act recorded on the record: the platform does not apply
# anything, and the record must not claim it did before someone did.
call POST "/api/v1/cube/changerequests/$KUBECUBE_NAMESPACE/$CR_ID/land" "$ADMIN_TOKEN" '{}'
assert_eq "202" "$CODE" "landing answers 202"

call GET "/api/v1/cube/changerequests/$KUBECUBE_NAMESPACE/$CR_ID" "$ADMIN_TOKEN"
assert_eq "Applied" "$(jget '.status.phase' "$BODY")" "the record says the change was landed"
assert_eq "$LOGIN_USER" "$(jget '.status.landedBy' "$BODY")" "the record says who landed it"

# A landed change is terminal: approving it again must not move it.
call POST "/api/v1/cube/changerequests/$KUBECUBE_NAMESPACE/$CR_ID/approve" "$REVIEWER_A_TOKEN" '{}'
case "$CODE" in
409 | 400) pass "approving a landed change is refused ($CODE)" ;;
*) fail "approving a landed change answered $CODE" ;;
esac
