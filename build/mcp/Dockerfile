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

# The MCP endpoint: the process that speaks the Model Context Protocol to a
# client and the platform's own API to cube. It is a separate binary on purpose,
# so the surface a client reaches is not the console's process.

FROM golang:1.20.7-alpine3.18 as builder

WORKDIR /workspace

# Copy the go source
COPY go.mod go.mod
COPY go.sum go.sum
COPY cmd/ cmd/
COPY pkg/ pkg/
COPY vendor/ vendor/

# Build
# TARGETARCH is set automatically by buildx; a plain native build leaves it
# empty, which makes GOARCH fall back to the build host's architecture.
ARG TARGETARCH
RUN	CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH GO111MODULE=on go build -mod=vendor -a -o kubecube-mcp cmd/kubecube-mcp/main.go

# A CA bundle is required at runtime: the process refuses to start without a way
# to verify the platform's certificate, so the image ships ca-certificates and
# the chart mounts cube-tls-secret's ca.crt over it.
RUN apk add --no-cache ca-certificates

FROM alpine:3.18
WORKDIR /
COPY --from=builder /workspace/kubecube-mcp .
ENTRYPOINT ["/kubecube-mcp"]
