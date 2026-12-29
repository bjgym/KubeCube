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
# Plan §7.9: a sandbox session gets four objects in the member, the owner's own
# write is what makes it Ready, and every write goes through the lock.

say "M2: sandbox write path"

login_token "$LOGIN_USER" "$LOGIN_PASS"
ADMIN_TOKEN="$LOGIN_TOKEN"

call POST "/api/v1/cube/agentsessions" "$ADMIN_TOKEN" \
  "$(jq -nc --arg ns "$KUBECUBE_NAMESPACE" --arg cluster "$MEMBER_CLUSTER" --arg user "$OWNER_USER" \
    '{metadata:{name:"sess-sandbox-acceptance",namespace:$ns},spec:{groupRef:{cluster:$cluster,namespace:$ns,name:"rg-acceptance"},owner:{user:$user},capabilities:["kubernetes","sandbox","helm"],tools:["list_group_resources","get_resource","render_member","validate_change","list_chart_versions","sandbox_apply","sandbox_rollback","run_smoke_test","destroy_sandbox","propose_change"],sandbox:{enabled:true,ttl:"1h"}}}')"
assert_eq "202" "$CODE" "creating a sandbox session answers 202"

for _ in $(seq 1 120); do
  call GET "/api/v1/cube/agentsessions/$KUBECUBE_NAMESPACE/sess-sandbox-acceptance" "$ADMIN_TOKEN"
  phase=$(jget '.status.phase' "$BODY")
  [ "$phase" = "Ready" ] && break
  sleep 2
done
assert_eq "Ready" "$phase" "the sandbox session becomes Ready after the owner's access is proven"

SANDBOX_NS=$(jget '.status.sandboxNamespace' "$BODY")
assert_ne "" "$SANDBOX_NS" "the session records its sandbox namespace"

# The four objects are the promise the namespace carries; check them in the
# member rather than trusting the status field alone.
kubectl --kubeconfig "$MEMBER_KUBECONFIG" get namespace "$SANDBOX_NS" >/dev/null 2>&1 &&
  pass "the sandbox namespace exists on the member" || fail "the sandbox namespace is missing"
kubectl --kubeconfig "$MEMBER_KUBECONFIG" -n "$SANDBOX_NS" get limitrange >/dev/null 2>&1 &&
  pass "the sandbox has a limit range" || fail "the sandbox has no limit range"
kubectl --kubeconfig "$MEMBER_KUBECONFIG" -n "$SANDBOX_NS" get resourcequota >/dev/null 2>&1 &&
  pass "the sandbox has a quota" || fail "the sandbox has no quota"
kubectl --kubeconfig "$MEMBER_KUBECONFIG" -n "$SANDBOX_NS" get networkpolicy >/dev/null 2>&1 &&
  pass "the sandbox has a network policy" || fail "the sandbox has no network policy"

call POST "/api/v1/cube/agentsessions/$KUBECUBE_NAMESPACE/sess-sandbox-acceptance/token" "$ADMIN_TOKEN" '{}'
assert_eq "200" "$CODE" "a Ready sandbox session issues a token"
SANDBOX_TOKEN=$(jget '.token' "$BODY")

# `manifests` is a list of YAML documents, not of parsed objects: the platform
# reads each one through its own decoder, and a JSON object in a string field is
# refused before anything reaches the cluster.
manifest=$(printf '%s\n' apiVersion: v1 kind: ConfigMap metadata: '  name: checkpoint' data: '  note: acceptance')

# The apply answers the recorded change set, not a request receipt: the write has
# already happened by the time it answers, so there is nothing to poll.
call POST "/api/v1/cube/agent/sandbox/changesets" "$SANDBOX_TOKEN" \
  "$(jq -nc --arg m "$manifest" '{manifests:[$m],idempotencyKey:"acceptance-apply-1"}')"
assert_eq "200" "$CODE" "applying a manifest answers the recorded change set"
assert_eq "Applied" "$(jget '.phase' "$BODY")" "the change set reaches Applied"
CHANGESET=$(jget '.name' "$BODY")
kubectl --kubeconfig "$MEMBER_KUBECONFIG" -n "$SANDBOX_NS" get configmap checkpoint >/dev/null 2>&1 &&
  pass "the object exists in the sandbox" || fail "the object is missing from the sandbox"

# A manifest that cannot be applied leaves a Failed record rather than silence.
broken=$(printf '%s\n' apiVersion: v1 kind: ConfigMap metadata: '  name: broken' '  namespace: another-namespace')
call POST "/api/v1/cube/agent/sandbox/changesets" "$SANDBOX_TOKEN" \
  "$(jq -nc --arg m "$broken" '{manifests:[$m],idempotencyKey:"acceptance-apply-2"}')"
case "$CODE" in
400 | 403)
  pass "a manifest for another namespace is refused ($CODE)"
  ;;
500)
  # A failure that reached the cluster leaves a Failed record; the answer is the
  # 500 that carries the per-object result, not a success.
  assert_eq "Failed" "$(jget '.phase' "$BODY")" "a failed apply is recorded as Failed"
  ;;
*) fail "a manifest for another namespace answered $CODE" ;;
esac

call POST "/api/v1/cube/agent/sandbox/changesets/$CHANGESET/rollback" "$SANDBOX_TOKEN" '{}'
assert_eq "202" "$CODE" "a landed change set can be rolled back"

# The lock is one object: two applies at once cannot interleave.
( call POST "/api/v1/cube/agent/sandbox/changesets" "$SANDBOX_TOKEN" \
  '{"manifests":[{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"locked"},"data":{}}],"idempotencyKey":"acceptance-lock-1"}' ) &
for _ in $(seq 1 40); do
  call POST "/api/v1/cube/agent/sandbox/changesets" "$SANDBOX_TOKEN" \
    '{"manifests":[{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"locked"},"data":{}}],"idempotencyKey":"acceptance-lock-2"}'
  [ "$CODE" = "409" ] && break
  sleep 0.2
done
wait || true
assert_eq "409" "$CODE" "a concurrent apply is refused with a retry hint"

call POST "/api/v1/cube/agent/sandbox/smoke-tests" "$SANDBOX_TOKEN" \
  '{"command":["sh","-c","echo ok"],"idempotencyKey":"acceptance-smoke-1"}'
assert_eq "202" "$CODE" "a smoke test answers a receipt"

# Cleanup: destroying the sandbox is deleting the namespace, and the session says
# so rather than leaving a Ready session without one.
call DELETE "/api/v1/cube/agent/sandbox" "$SANDBOX_TOKEN"
assert_eq "202" "$CODE" "destroying the sandbox is accepted"

save_state m2_sandbox "$SANDBOX_NS"
