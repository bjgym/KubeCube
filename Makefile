# Copyright 2021 The KubeCube Authors. All rights reserved.
# Use of this source code is governed by the MIT license
# that can be found in the LICENSE file.

# IMG remains an override for older single-component builds.
IMAGE_CUBE ?= $(if $(IMG),$(IMG),docker-hub.gitee.work/gitee-test/cube:v1.8.21-amd64)
IMAGE_WARDEN ?= $(if $(IMG),$(IMG),docker-hub.gitee.work/gitee-test/warden:v1.8.4)
IMAGE_WARDEN_INIT ?= $(if $(IMG),$(IMG),docker-hub.gitee.work/gitee-test/warden-init:v1.8.2)
ifneq ($(strip $(IMG)),)
ifneq ($(word 2,$(filter docker-build-%,$(MAKECMDGOALS))),)
$(error Use IMAGE_CUBE, IMAGE_WARDEN and IMAGE_WARDEN_INIT for multiple components)
endif
endif
IMAGE_MCP ?= docker-hub.gitee.work/gitee-test/mcp:v0.1.9-amd64
MULTI_ARCH ?= true
# Where the sibling installer and chart checkouts live, so the cube image can
# carry the artefacts one onboarding command needs. A checkout that has them as
# siblings of this repository needs nothing; CI passes its own paths.
INSTALLER_DIR ?= ../kubecube-installer
CHART_DIR ?= ../kubecube-chart
# The directory inside the build context the artefacts are assembled into, and
# the path inside the image the handler reads. build/cube/Dockerfile is the other
# half of both.
INSTALL_BUNDLE_STAGE ?= build/cube/install-bundle
INSTALL_BUNDLE_DIR ?= /opt/kubecube/install

# TAR_NO_MACOS_METADATA is how the bundle's archives are written so the files
# inside them are the files that were copied and nothing else.
#
# A macOS checkout stores extended attributes on the scripts (com.apple.provenance
# is the one seen here), and GNU tar — the tar a Linux pivot and a member's host
# use — turns each of those into a `._name` AppleDouble entry beside the real file.
# bsdtar on the build host does not show them, so a bundle built on macOS looked
# correct there and unpacked into twice as many files on the member. COPYFILE_DISABLE=1
# keeps AppleDouble entries out; `--no-xattrs` is what drops the pax extended
# header that still made every GNU tar extraction of the bundle print
# "Ignoring unknown extended header keyword 'LIBARCHIVE.xattr...'" for each file.
TAR_NO_MACOS_METADATA := COPYFILE_DISABLE=1 tar --no-xattrs
# Produce CRDs that work back to Kubernetes 1.11 (no version conversion)
CRD_OPTIONS ?= "crd:trivialVersions=true,preserveUnknownFields=false"

# Get the currently used golang install path (in GOPATH/bin, unless GOBIN is set)
ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

GOFILES=$(shell find . -name "*.go" -type f -not -path "./vendor/*")

.PHONY: all build build-cube build-warden build-mcp install-bundle clean-install-bundle
all: build ## Build Linux binaries using the current architecture by default.

build: build-cube build-warden build-mcp ## Build cube, warden and mcp from vendor.

##@ General

# The help target prints out all targets with their descriptions organized
# beneath their categories. The categories are represented by '##@' and the
# target descriptions by '##'. The awk commands is responsible for reading the
# entire set of makefiles included in this invocation, looking for lines of the
# file as xyz: ## something, and then pretty-format the target and help. Then,
# if there's a line with ##@ something, that gets pretty-printed as a category.
# More info on the usage of ANSI control characters for terminal formatting:
# https://en.wikipedia.org/wiki/ANSI_escape_code#SGR_parameters
# More info on the awk command:
# http://linuxcommand.org/lc3_adv_awk.php

help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Tools

# make manifests: if do any modify to crd api
manifests: controller-gen ## Generate WebhookConfiguration, ClusterRole and CustomResourceDefinition objects.
	$(CONTROLLER_GEN) $(CRD_OPTIONS) rbac:roleName=manager-role webhook paths="./..." output:crd:artifacts:config=config/crd/bases

generate: controller-gen ## Generate code containing DeepCopy, DeepCopyInto, and DeepCopyObject method implementations.
	$(CONTROLLER_GEN) object:headerFile="hack/boilerplate.go.txt" paths="./..."

fmt: ## Run go fmt against code.
	@gofmt -s -w ${GOFILES}

fmt-check:
	@diff=`gofmt -s -l ${GOFILES}`; \
	if [ -n "$${diff}" ]; then \
		echo "Please run 'make fmt' and commit the result:"; \
		echo "$${diff}"; \
		exit 1; \
	fi;

# Pinned, because the template embedded in the generated docs changes between
# swag releases and the vendored runtime has to match it. v1.7.9 emits
# swag.Spec/InfoInstanceName, which vendor/github.com/swaggo/swag v1.6.7 does not
# define, so its output does not compile — it was tried, and reverted. v1.7.0 is
# what docs/ contains today and is the version it was last generated with.
# Bumping this means bumping the vendor tree in the same change, and regenerating.
SWAG_VERSION ?= v1.7.0

swag-gen:
	go run github.com/swaggo/swag/cmd/swag@$(SWAG_VERSION) init --parseDependency --parseInternal --parseDepth 3 -g ./pkg/apiserver/apiserver.go

vendor:
	go mod vendor

vet: ## Run go vet against code.
	go vet ./...

.PHONY: test test-integration image-plan install uninstall crd-plan crd-apply crd-delete
UNIT_PACKAGES ?= ./cmd/cube/... ./cmd/warden/... ./pkg/warden ./pkg/multicluster/scout ./pkg/utils/ctrlopts ./pkg/apiserver ./pkg/apiserver/cubeapi/authorization
test: ## Run offline unit checks with vendored dependencies and no code generation.
	GOPROXY=off go test -mod=vendor -p=1 -count=1 $(UNIT_PACKAGES)

test-integration: ## Run broader tests with existing envtest assets and a disposable target.
	@test -x "$(KUBEBUILDER_ASSETS)/kube-apiserver" && test -x "$(KUBEBUILDER_ASSETS)/etcd" || (echo "Set KUBEBUILDER_ASSETS to the directory from setup-envtest use -p path"; exit 2)
	KUBEBUILDER_ASSETS="$(KUBEBUILDER_ASSETS)" go test -mod=vendor -p=1 -count=1 ./pkg/...

##@ Run

run-cube: runtime-files ## Start the pivot API with deploy/tls, kubeconfig and the sibling chart.
	@test -r "$(CHART_DIR)/values.yaml" || (echo "Check CHART_DIR=$(CHART_DIR)"; exit 2)
	KUBECUBE_CHART_DIR="$(CHART_DIR)" bash hack/run_cube.sh

runtime-files:
	@test -r deploy/tls/tls.crt && test -r deploy/tls/tls.key || (echo "Provide deploy/tls/tls.crt and deploy/tls/tls.key"; exit 2)
	@test -n "$$KUBECONFIG" || test -r "$$HOME/.kube/config" || (echo "Set KUBECONFIG or supply ~/.kube/config"; exit 2)

run-warden: runtime-files ## Run local warden with deploy/tls and kubeconfig.
	bash hack/run_warden.sh

##@ Build

## build biniaries

build-cube: ## Build the pivot binary. MULTI_ARCH=false selects Linux amd64.
ifeq ($(MULTI_ARCH),true)
	CGO_ENABLED=0 GOOS=linux GO111MODULE=on go build -mod=vendor -o cube cmd/cube/main.go
else
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GO111MODULE=on go build -mod=vendor -o cube cmd/cube/main.go
endif

build-warden: ## Build the member binary.
ifeq ($(MULTI_ARCH),true)
	CGO_ENABLED=0 GOOS=linux GO111MODULE=on go build -mod=vendor -o warden cmd/warden/main.go
else
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GO111MODULE=on go build -mod=vendor -o warden cmd/warden/main.go
endif
# The MCP endpoint is a separate binary: it talks to clients and to cube, and it
# must not share the console's process.
build-mcp: ## Build the MCP endpoint.
ifeq ($(MULTI_ARCH),true)
	CGO_ENABLED=0 GOOS=linux GO111MODULE=on go build -mod=vendor -o kubecube-mcp cmd/kubecube-mcp/main.go
else
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GO111MODULE=on go build -mod=vendor -o kubecube-mcp cmd/kubecube-mcp/main.go
endif

## onboarding bundle

# install-bundle assembles the files one onboarding command downloads.
#
# The pivot serves its own copies rather than pointing a target cluster at a
# shared download host: an enterprise install has no route to that host, and a
# host that has to stay reachable is one more thing an install depends on. The
# files are the installer scripts, the manifests they reference and the chart —
# the same three things an offline bundle carries, minus the images.
#
# The target fails rather than skipping: a cube image without them serves a
# command whose downloads 404, which is worse than not serving a command at all.
install-bundle: ## Package INSTALLER_DIR and CHART_DIR into the onboarding bundle.
	@test -d "$(INSTALLER_DIR)" || (echo "INSTALLER_DIR=$(INSTALLER_DIR) does not exist; point it at the kubecube-installer checkout" && exit 1)
	@test -d "$(CHART_DIR)" || (echo "CHART_DIR=$(CHART_DIR) does not exist; point it at the kubecube-chart checkout" && exit 1)
	@rm -rf "$(INSTALL_BUNDLE_STAGE)"
	@mkdir -p "$(INSTALL_BUNDLE_STAGE)/manifests"
	@echo "assembling the onboarding bundle from $(INSTALLER_DIR) and $(CHART_DIR)"
	@cp "$(INSTALLER_DIR)"/*.sh "$(INSTALL_BUNDLE_STAGE)/manifests/"
	@cp "$(INSTALLER_DIR)/install.conf" "$(INSTALL_BUNDLE_STAGE)/manifests/"
	@cp -a "$(INSTALLER_DIR)/cni" "$(INSTALL_BUNDLE_STAGE)/manifests/"
	@cp "$(INSTALLER_DIR)/member-bootstrap.sh" "$(INSTALL_BUNDLE_STAGE)/member-bootstrap.sh"
	@$(TAR_NO_MACOS_METADATA) -C "$(INSTALL_BUNDLE_STAGE)/manifests" -czf "$(INSTALL_BUNDLE_STAGE)/manifests.tar.gz" .
	@$(TAR_NO_MACOS_METADATA) --exclude=.git --exclude='.env*' -C "$(CHART_DIR)/.." -czf "$(INSTALL_BUNDLE_STAGE)/kubecube-chart.tar.gz" "$(notdir $(CHART_DIR))"
	@rm -rf "$(INSTALL_BUNDLE_STAGE)/manifests"
	@echo "onboarding bundle: $$(find "$(INSTALL_BUNDLE_STAGE)" -maxdepth 1 -type f | wc -l) files"

clean-install-bundle: ## Remove the staging directory only.
	@rm -rf "$(INSTALL_BUNDLE_STAGE)"

##@ Container images

image-plan: ## Print component references without contacting Docker or a registry.
	@printf '%s\n' 'cube=$(IMAGE_CUBE)' 'warden=$(IMAGE_WARDEN)' 'warden-init=$(IMAGE_WARDEN_INIT)' 'mcp=$(IMAGE_MCP)'
	@echo "Multi-arch publication targets push linux/arm,linux/arm64,linux/amd64."


# Keep local image assembly separate from the buildx publication targets.
.PHONY: local-images
local-images: image-plan ## Cross-build all four images for one ARCH from local dependencies, without pushing.
	IMAGE_CUBE="$(IMAGE_CUBE)" IMAGE_WARDEN="$(IMAGE_WARDEN)" \
	IMAGE_WARDEN_INIT="$(IMAGE_WARDEN_INIT)" IMAGE_MCP="$(IMAGE_MCP)" \
	INSTALLER_DIR="$(INSTALLER_DIR)" CHART_DIR="$(CHART_DIR)" \
	bash hack/build-local-images.sh

docker-build-cube: vendor install-bundle ## Build local cube image.
	MULTI_ARCH=false
	docker build -f ./build/cube/Dockerfile -t $(IMAGE_CUBE) .

docker-build-cube-multi-arch: vendor install-bundle ## Build and push multi-architecture cube image.
	@echo "Publishing $(IMAGE_CUBE) to linux/arm,linux/arm64,linux/amd64"
	MULTI_ARCH=true
	docker buildx build -f ./build/cube/Dockerfile -t $(IMAGE_CUBE) --platform=linux/arm,linux/arm64,linux/amd64 . --push

docker-build-warden: vendor ## Build local warden image.
	docker build -f ./build/warden/Dockerfile -t $(IMAGE_WARDEN) .

docker-build-warden-multi-arch: vendor ## Build and push multi-architecture warden image.
	@echo "Publishing $(IMAGE_WARDEN) to linux/arm,linux/arm64,linux/amd64"
	MULTI_ARCH=true
	docker buildx build -f ./build/warden/Dockerfile -t $(IMAGE_WARDEN) --platform=linux/arm,linux/arm64,linux/amd64 . --push

docker-build-warden-init: ## Build local warden-init image.
	docker build -f ./build/warden/init.Dockerfile -t $(IMAGE_WARDEN_INIT) .

docker-build-warden-init-multi-arch: ## Build and push multi-architecture warden-init image.
	@echo "Publishing $(IMAGE_WARDEN_INIT) to linux/arm,linux/arm64,linux/amd64"
	docker buildx build -f ./build/warden/init.Dockerfile -t $(IMAGE_WARDEN_INIT) --platform=linux/arm,linux/arm64,linux/amd64 . --push
docker-build-mcp: vendor ## Build local mcp image.
	MULTI_ARCH=false
	docker build -f ./build/mcp/Dockerfile -t ${IMAGE_MCP} .

docker-build-mcp-multi-arch: vendor ## Build and push multi-architecture mcp image.
	@echo "Publishing $(IMAGE_MCP) to linux/arm,linux/arm64,linux/amd64"
	MULTI_ARCH=true
	docker buildx build -f ./build/mcp/Dockerfile -t ${IMAGE_MCP} --platform=linux/arm,linux/arm64,linux/amd64 . --push

##@ Deployment

crd-plan: ## Show context, CRDs and existing instance counts without mutation.
	bash hack/crds.sh plan

install: crd-apply ## Alias for crd-apply. Installs CRDs only.
uninstall: crd-delete ## Alias for crd-delete. Deletes CRDs and all their instances.

crd-apply: ## Apply checked-in CRDs after CONFIRM_CRDS matches the reviewed context.
	bash hack/crds.sh apply

crd-delete: ## Delete the listed types and instances after explicit context confirmation.
	bash hack/crds.sh delete

CONTROLLER_GEN = $(shell pwd)/bin/controller-gen
## Download controller-gen locally if necessary.
controller-gen:
	$(call go-get-tool,$(CONTROLLER_GEN),sigs.k8s.io/controller-tools/cmd/controller-gen@v0.4.1)

KUSTOMIZE = $(shell pwd)/bin/kustomize
## Download kustomize locally if necessary.
kustomize:
	$(call go-get-tool,$(KUSTOMIZE),sigs.k8s.io/kustomize/kustomize/v3@v3.8.7)

# go-get-tool will 'go get' any package $2 and install it to $1.
PROJECT_DIR := $(shell dirname $(abspath $(lastword $(MAKEFILE_LIST))))
define go-get-tool
@[ -f $(1) ] || { \
set -e ;\
TMP_DIR=$$(mktemp -d) ;\
cd $$TMP_DIR ;\
go mod init tmp ;\
echo "Downloading $(2)" ;\
GOBIN=$(PROJECT_DIR)/bin go install $(2) ;\
rm -rf $$TMP_DIR ;\
}
endef


lint: golangci-lint ## Run golangci-lint
	$(GOLANGCI-LINT) run --timeout=10m

GOLANGCI-LINT = ./bin/golangci-lint
golangci-lint: ## Download golangci-lint locally if necessary.
	$(call get-golangci-lint,$(GOLANGCI-LINT))

define get-golangci-lint
@[ -f $(1) ] || { \
set -e ;\
curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/master/install.sh | sh -s v1.52.0 ;\
}
endef
