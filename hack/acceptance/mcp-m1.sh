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
# Plan §7.3-7.6: a person makes a group, gives it a member, opens a readonly
# session, and the session reads what the group's live membership says it may.

say "M1: group, membership, session, token"

login_token "$LOGIN_USER" "$LOGIN_PASS"
ADMIN_TOKEN="$LOGIN_TOKEN"

call POST "/api/v1/cube/resourcegroups" "$ADMIN_TOKEN" \
  "$(jq -nc --arg ns "$KUBECUBE_NAMESPACE" --arg c "$MEMBER_CLUSTER" \
    '{metadata:{name:"rg-acceptance",namespace:$ns},spec:{displayName:"acceptance",cluster:$c,scope:{deniedKinds:["v1/Secret"]},agent:{defaultMode:"readonly",maxSessionTTL:"2h"}}}')"
if [ "$CODE" = "409" ]; then
  call GET "/api/v1/cube/resourcegroups/$KUBECUBE_NAMESPACE/rg-acceptance" "$ADMIN_TOKEN"
fi
assert_eq "200" "$CODE" "the group exists"
assert_has "rg-acceptance" "$BODY" "the group answers with its name"

call POST "/api/v1/cube/resourcegroups/$KUBECUBE_NAMESPACE/rg-acceptance/members" "$ADMIN_TOKEN" \
  "$(member_body apps/v1 Deployment web)"
assert_eq "200" "$CODE" "a member can be declared"

# The group's status is what the read surface consults; a member that never
# appears there means the controller has not observed it yet.
for _ in $(seq 1 30); do
  call GET "/api/v1/cube/resourcegroups/$KUBECUBE_NAMESPACE/rg-acceptance" "$ADMIN_TOKEN"
  phase=$(jget '.status.phase' "$BODY")
  [ "$phase" = "Ready" ] && break
  sleep 2
done
assert_eq "Ready" "$phase" "the group is Ready after its members are observed"

call POST "/api/v1/cube/agentsessions" "$ADMIN_TOKEN" \
  "$(jq -nc --arg ns "$KUBECUBE_NAMESPACE" --arg cluster "$MEMBER_CLUSTER" --arg g "rg-acceptance" --arg user "$OWNER_USER" \
    '{metadata:{name:"sess-readonly-acceptance",namespace:$ns},spec:{groupRef:{cluster:$cluster,namespace:$ns,name:$g},owner:{user:$user},capabilities:["kubernetes","helm"],sandbox:{enabled:false},tools:["list_group_resources","get_resource","get_events","get_logs","render_member","validate_change","list_chart_versions"]}}')"
assert_eq "202" "$CODE" "creating a session answers 202"
assert_eq "" "$(jget '.session.status.tokenJTI' "$BODY")" "the creating answer carries no token"

for _ in $(seq 1 60); do
  call GET "/api/v1/cube/agentsessions/$KUBECUBE_NAMESPACE/sess-readonly-acceptance" "$ADMIN_TOKEN"
  phase=$(jget '.status.phase' "$BODY")
  [ "$phase" = "Ready" ] && break
  sleep 2
done
assert_eq "Ready" "$phase" "the readonly session becomes Ready without a sandbox"

call POST "/api/v1/cube/agentsessions/$KUBECUBE_NAMESPACE/sess-readonly-acceptance/token" "$ADMIN_TOKEN" '{}'
assert_eq "200" "$CODE" "a Ready session issues a token"
SESSION_TOKEN=$(jget '.token' "$BODY")
assert_eq "3" "$(printf '%s' "$SESSION_TOKEN" | awk -F. '{print NF}')" \
  "the token is a signed JWT (three dot-separated parts)"

call GET "/api/v1/cube/agentsessions/$KUBECUBE_NAMESPACE/sess-readonly-acceptance" "$ADMIN_TOKEN"
assert_has "tokenJTI" "$BODY" "the session records the token's jti"
case "$BODY" in
*"$SESSION_TOKEN"*) fail "the session object carries the token itself" ;;
*) pass "the session object does not carry the token" ;;
esac

# The read surface: a declared member is inside the baseline, an object outside
# it is refused with an actionable hint, and a Secret is refused outright.
call GET "/api/v1/cube/agent/group" "$SESSION_TOKEN"
assert_eq "200" "$CODE" "the session lists its group"
assert_has "web" "$BODY" "the group's declared member is listed"

call GET "/api/v1/cube/agent/resources/$SPACE/deployments/web?apiVersion=apps/v1" "$SESSION_TOKEN"
assert_eq "200" "$CODE" "a member inside the baseline is readable"
assert_has "Deployment" "$BODY" "the read returns the object with its kind"

call GET "/api/v1/cube/agent/resources/$SPACE/deployments/other?apiVersion=apps/v1" "$SESSION_TOKEN"
assert_eq "403" "$CODE" "an object outside the baseline is refused"
assert_eq "true" "$(jget '.data.hint.request_permission' "$BODY")" "the refusal tells the session it may ask"

call GET "/api/v1/cube/agent/resources/$SPACE/secrets/anything?apiVersion=v1" "$SESSION_TOKEN"
assert_eq "403" "$CODE" "a Secret is refused even inside the baseline"

call GET "/api/v1/cube/agent/resources/$SPACE/deployments/web/events?apiVersion=apps/v1" "$SESSION_TOKEN"
assert_eq "200" "$CODE" "events of an allowed object are readable"

call GET "/api/v1/cube/agent/resources/$SPACE/pods/web/logs?apiVersion=v1&tailLines=10" "$SESSION_TOKEN"
case "$CODE" in
200 | 404) pass "logs are reachable for an allowed object ($CODE)" ;;
*) fail "logs answered $CODE for an allowed object" ;;
esac

save_state m1_session "sess-readonly-acceptance"
save_state m1_token "$SESSION_TOKEN"

# The audit stage searches by the session's UID, so it has to survive this
# stage. Reading it from the object keeps the id the platform actually assigned
# rather than one reconstructed from the name.
call GET "/api/v1/cube/agentsessions/$KUBECUBE_NAMESPACE/sess-readonly-acceptance" "$ADMIN_TOKEN"
SESSION_UID=$(jget '.metadata.uid' "$BODY")
[ -n "$SESSION_UID" ] || fail "the session was read back without a UID"
save_state m1_session_uid "$SESSION_UID"
