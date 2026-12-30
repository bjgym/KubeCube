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

ARG GO_IMAGE=golang:1.20.7-alpine3.18
ARG RUNTIME_IMAGE=alpine:3.18

# Build the manager binary
FROM ${GO_IMAGE} as builder

WORKDIR /workspace

# Copy the go source
COPY go.mod go.mod
COPY go.sum go.sum
COPY cmd/ cmd/
COPY config/ config/
COPY pkg/ pkg/
COPY docs/ docs/
COPY vendor/ vendor/
COPY Makefile Makefile

# Build
# TARGETARCH is set automatically by buildx; a plain native build leaves it
# empty, which makes GOARCH fall back to the build host's architecture.
ARG TARGETARCH
RUN	CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH GO111MODULE=on go build -mod=vendor -a -o cube cmd/cube/main.go

# Use distroless as minimal base image to package the manager binary
# Refer to https://github.com/GoogleContainerTools/distroless for more details
FROM ${RUNTIME_IMAGE}
# Git chart sources use the HTTPS transport and the system trust store.
RUN apk add --no-cache git ca-certificates
WORKDIR /
COPY --from=builder /workspace/cube .

# The onboarding bundle: the files one `curl | bash` command downloads from this
# pivot, after the token it carries is redeemed.
#
# The pivot serves them rather than pointing a target cluster at a shared
# download host, because an enterprise install has no route to that host and a
# host that has to stay reachable is one more thing an install depends on. The
# directory is assembled by `make install-bundle` before this image is built; a
# build without it produces a pivot that mints tokens and then 404s the
# downloads, which is why the Makefile target fails rather than skipping.
#
# KUBECUBE_INSTALL_BUNDLE_DIR is the other half of this path; see
# pkg/apiserver/cubeapi/install/bundle.go.
#
# The path is relative to the build context, which is the repository root (the
# Makefile builds with `.`), not this file's directory: `make install-bundle`
# assembles the artefacts into build/cube/install-bundle, so that is the path
# that resolves here. A bare `install-bundle/` looks for them at the root and
# fails every cube build.
COPY build/cube/install-bundle/ /opt/kubecube/install/

ENV KUBECUBE_INSTALL_BUNDLE_DIR=/opt/kubecube/install

ENTRYPOINT ["/cube"]
