#Copyright 2021 KubeCube Authors
#
#Licensed under the Apache License, Version 2.0 (the "License");
#you may not use this file except in compliance with the License.
#You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
#Unless required by applicable law or agreed to in writing, software
#distributed under the License is distributed on an "AS IS" BASIS,
#WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#See the License for the specific language governing permissions and
#limitations under the License.

# Build the manager binary
FROM golang:1.20.7-alpine3.18 as builder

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
FROM alpine:3.18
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
