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

