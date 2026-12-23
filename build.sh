#!/bin/sh
# Build and push KubeCube core images (cube, warden, mcp) as docker-hub.gitee.work/gitee-test/<name>:<tag>.
# Usage: sh KubeCube/build.sh [all|cube|warden|mcp] | list

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

REGISTRY="${REGISTRY:-docker-hub.gitee.work}"
NAMESPACE="${NAMESPACE:-gitee-test}"
REGISTRY_USER="${REGISTRY_USER:-gitee}"
REGISTRY_PASSWORD="${REGISTRY_PASSWORD:-gitee}"
PLATFORMS="${PLATFORMS:-linux/amd64,linux/arm64}"
PUSH="${PUSH:-true}"
DRY_RUN="${DRY_RUN:-false}"
BUILDX_BUILDER="${BUILDX_BUILDER:-}"

CUBE_IMAGE_NAME="${CUBE_IMAGE_NAME:-cube}"
CUBE_TAG="${CUBE_TAG:-v1.8.3}"
WARDEN_IMAGE_NAME="${WARDEN_IMAGE_NAME:-warden}"
WARDEN_TAG="${WARDEN_TAG:-v1.8.2}"
MCP_IMAGE_NAME="${MCP_IMAGE_NAME:-mcp}"
MCP_TAG="${MCP_TAG:-v0.1.0}"

DOCKER_HUB_MIRROR="${DOCKER_HUB_MIRROR:-}"
DOCKER_HUB_MIRROR="${DOCKER_HUB_MIRROR%/}"
GO_IMAGE="${GO_IMAGE:-${DOCKER_HUB_MIRROR:+${DOCKER_HUB_MIRROR}/library/golang:1.20.7-alpine3.18}}"
RUNTIME_IMAGE="${RUNTIME_IMAGE:-${DOCKER_HUB_MIRROR:+${DOCKER_HUB_MIRROR}/library/alpine:3.18}}"
ALPINE_MIRROR="${ALPINE_MIRROR:-}"
ALPINE_MIRROR="${ALPINE_MIRROR%/}"

ensure_buildx_builder() {
  if docker buildx inspect 2>/dev/null | grep -q '^Driver:[[:space:]]*docker-container$'; then
    return 0
  fi
  if ! docker buildx inspect kubecube-multiarch >/dev/null 2>&1; then
    docker buildx create --name kubecube-multiarch --driver docker-container >/dev/null
  fi
  docker buildx use kubecube-multiarch
}

usage() {
  cat >&2 <<'EOF'
Usage: sh KubeCube/build.sh [all|cube|warden|mcp]
       sh KubeCube/build.sh list
EOF
}

list_targets() {
  printf '%s %s\n' cube "${REGISTRY}/${NAMESPACE}/${CUBE_IMAGE_NAME}:${CUBE_TAG}"
  printf '%s %s\n' warden "${REGISTRY}/${NAMESPACE}/${WARDEN_IMAGE_NAME}:${WARDEN_TAG}"
  printf '%s %s\n' mcp "${REGISTRY}/${NAMESPACE}/${MCP_IMAGE_NAME}:${MCP_TAG}"
}

build_target() {
  _dockerfile=$1
  _target_image=$2
  _with_alpine_mirror=$3

  set -- buildx build --platform "${PLATFORMS}"
  if [ -n "${BUILDX_BUILDER}" ]; then
    set -- "$@" --builder "${BUILDX_BUILDER}"
  fi
  if [ -n "${GO_IMAGE}" ]; then
    set -- "$@" --build-arg "GO_IMAGE=${GO_IMAGE}"
  fi
  if [ -n "${RUNTIME_IMAGE}" ]; then
    set -- "$@" --build-arg "RUNTIME_IMAGE=${RUNTIME_IMAGE}"
  fi
  if [ "${_with_alpine_mirror}" = "true" ] && [ -n "${ALPINE_MIRROR}" ]; then
    set -- "$@" --build-arg "ALPINE_MIRROR=${ALPINE_MIRROR}"
  fi
  set -- "$@" -f "${_dockerfile}" -t "${_target_image}" "${OUTPUT_FLAG}" "${SCRIPT_DIR}"

  if [ "${DRY_RUN}" = "true" ]; then
    printf 'DRY_RUN: target image: %s\n' "${_target_image}"
    printf 'DRY_RUN: docker'
    for arg in "$@"; do
      printf ' %s' "${arg}"
    done
    printf '\n'
    return 0
  fi

  [ -f "${_dockerfile}" ] || {
    echo "error: Dockerfile not found: ${_dockerfile}" >&2
    exit 1
  }

  docker "$@"
}

build_cube() {
  if [ "${DRY_RUN}" = "true" ]; then
    if [ ! -d "${SCRIPT_DIR}/build/cube/install-bundle" ]; then
      printf 'DRY_RUN: (cd %s && make install-bundle)\n' "${SCRIPT_DIR}"
    fi
  elif [ ! -d "${SCRIPT_DIR}/build/cube/install-bundle" ]; then
    (cd "${SCRIPT_DIR}" && make install-bundle)
  fi
  build_target "${SCRIPT_DIR}/build/cube/Dockerfile" "${REGISTRY}/${NAMESPACE}/${CUBE_IMAGE_NAME}:${CUBE_TAG}" false
}

build_warden() {
  build_target "${SCRIPT_DIR}/build/warden/Dockerfile" "${REGISTRY}/${NAMESPACE}/${WARDEN_IMAGE_NAME}:${WARDEN_TAG}" false
}

build_mcp() {
  build_target "${SCRIPT_DIR}/build/mcp/Dockerfile" "${REGISTRY}/${NAMESPACE}/${MCP_IMAGE_NAME}:${MCP_TAG}" true
}

if [ "$#" -gt 1 ]; then
  usage
  exit 2
fi

target=${1:-all}
case "${target}" in
  list|--list)
    list_targets
    exit 0
    ;;
  all|cube|warden|mcp)
    ;;
  *)
    echo "error: unknown target: ${target}" >&2
    usage
    exit 2
    ;;
esac

case "${PUSH}" in
  true)
    OUTPUT_FLAG=--push
    ;;
  false)
    case "${PLATFORMS}" in
      *,*)
        echo "error: multi-platform builds require PUSH=true (PLATFORMS=${PLATFORMS})" >&2
        exit 1
        ;;
    esac
    OUTPUT_FLAG=--load
    ;;
  *)
    echo "error: PUSH must be true or false (got '${PUSH}')" >&2
    exit 1
    ;;
esac

if [ "${DRY_RUN}" = "true" ]; then
  if [ "${PUSH}" = "true" ]; then
    printf 'DRY_RUN: printf '\''%%s\\n'\'' "$REGISTRY_PASSWORD" | docker login %s -u %s --password-stdin\n' "${REGISTRY}" "${REGISTRY_USER}"
  fi
else
  if [ "${PUSH}" = "true" ]; then
    if [ -z "${BUILDX_BUILDER}" ]; then
      ensure_buildx_builder
    fi
    printf '%s\n' "${REGISTRY_PASSWORD}" | docker login "${REGISTRY}" -u "${REGISTRY_USER}" --password-stdin >&2
  fi
fi

case "${target}" in
  all)
    build_cube
    build_warden
    build_mcp
    ;;
  cube) build_cube ;;
  warden) build_warden ;;
  mcp) build_mcp ;;
esac
