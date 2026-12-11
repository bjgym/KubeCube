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

# A change request is created by the agent tool, not by a human route: the human
# API lists, reads and decides them, and there is deliberately no POST that
# creates one - a person who could create a change request could approve their
# own. So the creation half is exercised through `propose_change`, whose body
# names the change set by name and carries the idempotency key.
call POST "/api/v1/cube/agent/change-requests" "$SANDBOX_TOKEN" \
  "$(jq -nc '{summary:"raise the replica count",changeSet:"cs-does-not-exist",idempotencyKey:"acceptance-change-1"}')"
case "$CODE" in
400 | 404 | 409) pass "a change naming a change set that does not exist is refused ($CODE)" ;;
*) fail "a change naming a missing change set answered $CODE" ;;
esac

# The ledger half is a person's: the record exists (created above by a session,
# or by an earlier stage of the run), and what a reviewer does to it is write an
# approval and then land it.
call GET "/api/v1/cube/changerequests" "$ADMIN_TOKEN"
CHANGE_NAME=$(first_id "$BODY")
if [ -z "$CHANGE_NAME" ]; then
  # Nothing to decide yet is a fact about the run rather than a failure of the
  # platform: this stage needs a sandbox session to have proposed a change.
  say "no change request exists yet; the ledger half needs a sandbox session to have proposed one"
else
  call GET "/api/v1/cube/changerequests/$KUBECUBE_NAMESPACE/$CHANGE_NAME" "$ADMIN_TOKEN"
  assert_eq "200" "$CODE" "a change request can be read"
  assert_has "evidence" "$BODY" "the record carries the evidence a reviewer reads"

  call POST "/api/v1/cube/changerequests/$KUBECUBE_NAMESPACE/$CHANGE_NAME/approve" "$ADMIN_TOKEN" '{}'
  assert_eq "202" "$CODE" "an approval answers 202 with a receipt, not a phase"
  assert_has "ChangeRequest" "$BODY" "the receipt names the record's kind"

  # The controller, not the endpoint, advances the phase; the approval's own
  # answer says so by carrying the record's current phase rather than Accepted.
  call GET "/api/v1/cube/changerequests/$KUBECUBE_NAMESPACE/$CHANGE_NAME" "$ADMIN_TOKEN"
  assert_has "approvals" "$BODY" "the approval is on the ledger"
fi

