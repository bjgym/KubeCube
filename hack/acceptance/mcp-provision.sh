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
# Checks the fixtures the acceptance scripts need (plan §7.2) and says what is
# missing. It creates nothing: the fixtures are a tenant, a project and members
# in a real cluster, and a script that quietly created half of them would leave
# the next run testing a different world.

set -euo pipefail

missing=0
need() { # what command
  printf 'MISSING %s\n  %s\n' "$1" "$2" >&2
  missing=$((missing + 1))
}

say "checking the acceptance fixtures"

command -v kubectl >/dev/null 2>&1 || need "kubectl" "install kubectl on the machine that runs the acceptance"
command -v jq >/dev/null 2>&1 || need "jq" "install jq"
command -v curl >/dev/null 2>&1 || need "curl" "install curl"

if [ -z "${MEMBER_KUBECONFIG:-}" ]; then
  need "MEMBER_KUBECONFIG" "point it at a kubeconfig for the member cluster"
else
  say "member cluster: $MEMBER_CLUSTER (kubeconfig $MEMBER_KUBECONFIG)"
fi

if ! curl -sS -m 5 -k "$PIVOT/healthz" >/dev/null 2>&1; then
  need "pivot reachable" "the pivot did not answer $PIVOT/healthz; is it installed and reachable?"
fi

# The two namespaces the scenarios use, and the two workloads whose labels the
# scope expressions match. They are read through kubectl so the check says what
# is missing rather than reporting a mysterious 403 later.
if [ -n "${MEMBER_KUBECONFIG:-}" ] && command -v kubectl >/dev/null 2>&1; then
  for ns in "$SPACE" "$SPACE2"; do
    if ! kubectl --kubeconfig "$MEMBER_KUBECONFIG" get namespace "$ns" >/dev/null 2>&1; then
      need "namespace $ns on $MEMBER_CLUSTER" \
        "kubectl --kubeconfig \$MEMBER_KUBECONFIG create namespace $ns"
    fi
  done
  for workload in web other; do
    if ! kubectl --kubeconfig "$MEMBER_KUBECONFIG" -n "$SPACE" get deployment "$workload" >/dev/null 2>&1; then
      need "deployment $workload in $SPACE" \
        "kubectl --kubeconfig \$MEMBER_KUBECONFIG -n $SPACE create deployment $workload --image=$MCP_SMOKE_IMAGE"
    fi
  done
fi

# The reviewers are people, and the platform has no CLI that creates one: the
# check names the two accounts and lets an administrator create them.
for reviewer in "$REVIEWER_A" "$REVIEWER_B"; do
  say "reviewer account $reviewer must exist with permission to approve agent requests"
done

if [ "$missing" -ne 0 ]; then
  say "$missing fixture(s) missing; nothing was created"
  exit 1
fi

say "fixtures look usable"
