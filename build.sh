#!/usr/bin/env bash
# Build Lantern release archives. Use `scripts/mk.sh build` for a local build.
#
# Usage: ./build.sh [OS/ARCH ...]
#
# LANTERN_BUILD_VERSION sets the version. The default is `git describe`.
# LANTERN_OUTPUT_DIR sets the output directory. The default is dist.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

VERSION="${LANTERN_BUILD_VERSION:-$(git describe --tags --always --dirty)}"
OUTPUT_DIR="${LANTERN_OUTPUT_DIR:-dist}"
TARGETS=("$@")
if [[ "${#TARGETS[@]}" -eq 0 ]]; then
  TARGETS=(linux/amd64 linux/arm64 darwin/amd64 darwin/arm64)
fi

mkdir -p "$OUTPUT_DIR"
archives=()
for target in "${TARGETS[@]}"; do
  if [[ ! "$target" =~ ^(linux|darwin)/(amd64|arm64)$ ]]; then
    echo "build.sh: unsupported target: $target" >&2
    exit 1
  fi
  goos="${target%/*}"
  goarch="${target#*/}"
  name="lantern-${VERSION}-${goos}-${goarch}"
  stage="$(mktemp -d)"
  mkdir "$stage/$name"
  for command in lantern lantern-gate; do
    echo "build $command $target"
    CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath -buildvcs=false \
      -ldflags="-s -w -buildid= -X main.version=${VERSION}" \
      -o "$stage/$name/$command" "./cmd/$command"
  done
  cp -R skills "$stage/$name/"
  cp start.sh config.example.json README.md NOTICE.md LICENSE "$stage/$name/"
  tar -C "$stage" -czf "$OUTPUT_DIR/$name.tar.gz" "$name"
  rm -rf "$stage"
  archives+=("$name.tar.gz")
done
(cd "$OUTPUT_DIR" && sha256sum "${archives[@]}" > SHA256SUMS)
echo "release archives: $OUTPUT_DIR"
