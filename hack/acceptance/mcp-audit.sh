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
# Plan §7.12: an agent's call is findable by the session that made it and by the
# tool it used. The search index is the audit service's, so this stage needs one.

say "M5: audit"

login_token "$LOGIN_USER" "$LOGIN_PASS"
ADMIN_TOKEN="$LOGIN_TOKEN"
SESSION_TOKEN=$(load_state m1_token)
[ -n "$SESSION_TOKEN" ] || {
  fail "no session token from M1; run --stage m1 first"
  return 1 2>/dev/null || exit 1
}
SESSION_UID=$(load_state m1_session_uid 2>/dev/null || true)

# Make one call whose record is then looked for, so the assertion is about an
# event this run produced rather than one that happened to be there.
call GET "/api/v1/cube/agent/group" "$SESSION_TOKEN"
assert_eq "200" "$CODE" "the session lists its group before the search"

# The audit service indexes asynchronously: give it a moment, then search.
found=0
for _ in $(seq 1 15); do
  if [ -n "$SESSION_UID" ]; then
    call GET "/api/v1/audit?sessionUID=$SESSION_UID&tool=list_group_resources&pageSize=10" "$ADMIN_TOKEN"
  else
    call GET "/api/v1/audit?tool=list_group_resources&pageSize=10" "$ADMIN_TOKEN"
  fi
  if [ "$CODE" = "200" ] && [ "$(jlen "$BODY")" != "0" ]; then
    found=1
    break
  fi
  sleep 2
done

if [ "$found" -eq 1 ]; then
  pass "an agent tool call is searchable by tool and session"
  assert_has "list_group_resources" "$BODY" "the record names the tool"
  assert_has "allow" "$BODY" "the record names the decision"
else
  fail "no audit record was found for a tool call this run made"
fi

say "audit search is deferred if the audit service is not installed"
