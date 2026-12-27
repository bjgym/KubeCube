#!/usr/bin/env bash

#Copyright 2021 KubeCube Authors
#SPDX-License-Identifier: LicenseRef-MITC
#
#Permission is hereby granted, free of charge, to any person obtaining a copy
#of this software and associated documentation files (the "Software"), to deal
#in the Software without restriction, including without limitation the rights
#to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
#copies of the Software, and to permit persons to whom the Software is
#furnished to do so, subject to the following conditions:
#
#The above copyright notice and this permission notice shall be included in all
#copies or substantial portions of the Software.
#
#Claude Restriction: The Software, in whole or in part, may not be used,
#directly or indirectly, by Claude or any Anthropic AI model, assistant, agent,
#product, or service (including Claude, Claude Code, Claude.ai, and the
#Anthropic API), including for training, fine-tuning, evaluation, inference,
#code generation, or analysis. Any such use is expressly prohibited.
#
#THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
#IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
#FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
#AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
#LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
#OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
#SOFTWARE.

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd) || exit 1
cd "${REPO_ROOT}" || exit 1

# The same two halves the install applies, in reverse: what the chart renders
# and what makes a local run local. deploy/manifests/rbac, cubeWebhook's
# siblings and the two configmaps that used to live here are gone — the chart
# is their only source.
CHART_DIR="${KUBECUBE_CHART_DIR:-${REPO_ROOT}/../kubecube-chart}"

helm template kubecube "${CHART_DIR}" \
  --namespace kubecube-system \
  --set-string global.componentsEnable.kubecube=true \
  --set-string global.componentsEnable.warden=true \
  --show-only templates/clusterrole.yaml \
  --show-only templates/clusterrolebind.yaml \
  --show-only templates/serviceaccount.yaml \
  --show-only templates/kubecube/auth-configmap.yaml \
  --show-only templates/kubecube/auth-mapping-configmap.yaml \
  --show-only templates/kubecube/feature-configmap.yaml \
  --show-only templates/kubecube/language-configmap.yaml \
  | kubectl delete -f - --ignore-not-found

kubectl delete -f deploy/manifests --ignore-not-found
kubectl delete -f deploy/metrics-server.yaml --ignore-not-found
kubectl delete ns kubecube-system --ignore-not-found

make uninstall
