#!/usr/bin/env bash
# Copyright 2026 KubeCube Authors
# SPDX-License-Identifier: LicenseRef-MITC
set -euo pipefail
arch=${ARCH:-$(go env GOARCH)}
engine=${ENGINE:-docker}
base=${BASE_IMAGE:-alpine:3.18}
hotplugs=${HOTPLUGS_DIR:-../hotplugs}
case "$arch" in
  amd64|arm64) platform=linux/$arch ;;
  arm) platform=linux/arm/v7; export GOARM=7 ;;
  *) echo 'Set ARCH=amd64, arm64 or arm (v7)' >&2; exit 2 ;;
esac
tags=("${IMAGE_CUBE:?}" "${IMAGE_WARDEN:?}" "${IMAGE_WARDEN_INIT:?}" "${IMAGE_MCP:?}")
targets=(cube warden warden-init mcp)
if [[ $(printf '%s\n' "${tags[@]}" | sort -u | wc -l) != 4 ]]; then
  echo 'Use distinct IMAGE_CUBE, IMAGE_WARDEN, IMAGE_WARDEN_INIT and IMAGE_MCP tags.' >&2
  exit 2
fi
if [[ $("$engine" image inspect --format '{{.Architecture}}' "$base") != "$arch" ]]; then
  echo "BASE_IMAGE must exist locally for $platform" >&2
  exit 2
fi
[[ -d $hotplugs/charts && -r $hotplugs/compress.sh && -r $hotplugs/install_hotplug.sh ]] || {
  echo "Set HOTPLUGS_DIR to a complete checkout. Checked $hotplugs" >&2
  exit 2
}
work=$(mktemp -d)
[[ -d $work && -n $work && $work != / ]] || exit 1
trap 'rm -rf -- "$work"' EXIT
ctx=$work/context
mkdir "$ctx"
make install-bundle INSTALL_BUNDLE_STAGE="$ctx/install-bundle"
cp -R "$hotplugs/charts" "$hotplugs/compress.sh" "$work/"
(cd "$work" && bash compress.sh)
mv "$work/third-charts.tar.gz" "$ctx/"
cp "$hotplugs/install_hotplug.sh" build/local.Dockerfile "$ctx/"
GOARCH="$arch" GOOS=linux CGO_ENABLED=0 GOPROXY=off go build -mod=vendor \
  -o "$ctx/" ./cmd/cube ./cmd/warden ./cmd/kubecube-mcp
for i in "${!targets[@]}"; do
  echo "Building ${targets[i]} for $platform as ${tags[i]} (local only)"
  "$engine" build --network none --platform "$platform" --build-arg BASE_IMAGE="$base" \
    --target "${targets[i]}" -t "${tags[i]}" -f "$ctx/local.Dockerfile" "$ctx"
done
