#!/usr/bin/env bash
# ARTEX cross-platform release builder.
#
# The default mode builds one target and embeds the already-exported frontend.
# `./build.sh --release` builds and packages all supported desktop/server targets.
#
# Environment variables:
#   LANTERN_TARGET_OS=linux             One target OS in single-target mode.
#   LANTERN_TARGET_ARCH=amd64           One target arch in single-target mode.
#   LANTERN_TARGETS=linux/amd64,...     Comma-separated targets for multi-target mode.
#   LANTERN_BUILD_VERSION=v0.3.3        Version embedded in the binary and archive name.
#   LANTERN_OUTPUT=/path/to/artex       Explicit binary path in single-target mode.
#   LANTERN_OUTPUT_DIR=dist             Directory for default binary paths.
#   LANTERN_PACKAGE=1                   Create a zip archive for each target.
#   LANTERN_PACKAGE_DIR=dist            Directory for release archives.
#   LANTERN_COMPRESS=off                UPX mode: off, auto, or required.
#   LANTERN_UPX_ARGS="--best --lzma"    Arguments passed to UPX.
#   LANTERN_SKIP_FRONTEND=1             Reuse server/webui/dist (for CI artifact builds).
#   LANTERN_SKIP_NPM_CI=1               Skip npm ci while rebuilding the frontend.
#   LANTERN_GOSUMDB=sum.golang.org      Go checksum database.
set -euo pipefail

cd "$(cd "$(dirname "$0")" && pwd)"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage:
  ./build.sh                         Build for the current OS and architecture
  ./build.sh --target linux/amd64   Build a single specified target
  ./build.sh --release               Build and package all supported targets

Options:
  --release              Build Linux, macOS, and Windows amd64/arm64 targets and create zips
  --target OS/ARCH       Set a single target, e.g. windows/amd64
  --upx                  Force UPX binary compression (may affect compatibility in some Linux environments)
  --no-compress          Do not use UPX; rely on the Go linker and zip compression only
  --help                 Show help

The multi-target list can be overridden via LANTERN_TARGETS, e.g.:
  LANTERN_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
EOF
}

RELEASE_TARGETS_DEFAULT="linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64"
LANTERN_RELEASE="${LANTERN_RELEASE:-0}"
LANTERN_COMPRESS="${LANTERN_COMPRESS:-off}"
LANTERN_PACKAGE="${LANTERN_PACKAGE:-0}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --release)
      LANTERN_RELEASE=1
      LANTERN_PACKAGE=1
      shift
      ;;
    --target)
      [ "$#" -ge 2 ] || die "--target requires an OS/ARCH argument"
      target_arg="$2"
      case "$target_arg" in
        */*)
          LANTERN_TARGET_OS="${target_arg%%/*}"
          LANTERN_TARGET_ARCH="${target_arg##*/}"
          LANTERN_TARGETS="$target_arg"
          ;;
        *) die "target must be OS/ARCH, e.g. linux/amd64" ;;
      esac
      shift 2
      ;;
    --no-compress)
      LANTERN_COMPRESS=0
      shift
      ;;
    --upx)
      LANTERN_COMPRESS=required
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *) die "unknown argument: $1 (use --help for usage)" ;;
  esac
done

command -v go >/dev/null 2>&1 || die "Go not found (the project needs Go 1.26 or newer)"

LANTERN_GOSUMDB="${LANTERN_GOSUMDB:-sum.golang.org}"
if [ -z "${LANTERN_BUILD_VERSION:-}" ]; then
  if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    LANTERN_BUILD_VERSION="$(git describe --tags --always --dirty)"
  else
    LANTERN_BUILD_VERSION="dev"
  fi
fi
# Release tags are commonly passed as v0.3.3; keep the binary version consistent.
LANTERN_BUILD_VERSION="${LANTERN_BUILD_VERSION#v}"
LANTERN_OUTPUT_DIR="${LANTERN_OUTPUT_DIR:-dist}"
LANTERN_PACKAGE_DIR="${LANTERN_PACKAGE_DIR:-$LANTERN_OUTPUT_DIR}"
LANTERN_UPX_ARGS="${LANTERN_UPX_ARGS:---best --lzma}"

if [ "${LANTERN_RELEASE}" = "1" ]; then
  LANTERN_TARGETS="${LANTERN_TARGETS:-$RELEASE_TARGETS_DEFAULT}"
else
  LANTERN_TARGET_OS="${LANTERN_TARGET_OS:-$(GOSUMDB="$LANTERN_GOSUMDB" go env GOOS)}"
  LANTERN_TARGET_ARCH="${LANTERN_TARGET_ARCH:-$(GOSUMDB="$LANTERN_GOSUMDB" go env GOARCH)}"
  LANTERN_TARGETS="${LANTERN_TARGETS:-${LANTERN_TARGET_OS}/${LANTERN_TARGET_ARCH}}"
fi

if [ "${LANTERN_SKIP_FRONTEND:-0}" = "1" ]; then
  [ -d server/webui/dist ] || die "LANTERN_SKIP_FRONTEND=1 but server/webui/dist does not exist"
else
  command -v npm >/dev/null 2>&1 || die "npm not found (the frontend static build needs Node.js/npm)"
  command -v rsync >/dev/null 2>&1 || die "rsync not found"
  info "Building frontend static assets"
  if [ "${LANTERN_SKIP_NPM_CI:-0}" != "1" ]; then
    (cd web && npm ci)
  fi
  (cd web && npm run build:static)
  info "Syncing frontend assets to server/webui/dist"
  mkdir -p server/webui/dist
  rsync -a --delete web/out/ server/webui/dist/
fi

compress_binary() {
  binary="$1"
  goos="$2"
  case "$LANTERN_COMPRESS" in
    0|off|false|none)
      info "Skipping UPX: $binary"
      return 0
      ;;
    auto|required|true|1) ;;
    *) die "LANTERN_COMPRESS must be off, auto, or required" ;;
  esac

  if ! command -v upx >/dev/null 2>&1; then
    if [ "$LANTERN_COMPRESS" = "required" ]; then
      die "LANTERN_COMPRESS=required but upx was not found"
    fi
    warn "upx not found; keeping the linker-compressed result: $binary"
    return 0
  fi

  before=$(wc -c < "$binary" | tr -d ' ')
  upx_args="$LANTERN_UPX_ARGS"
  [ "$goos" = "darwin" ] && upx_args="$upx_args --force-macos"
  # shellcheck disable=SC2086
  if ! upx $upx_args -- "$binary"; then
    if [ "$LANTERN_COMPRESS" = "required" ]; then
      die "UPX compression failed: $binary"
    fi
    warn "UPX does not support this target format; keeping the uncompressed binary: $binary"
    return 0
  fi
  after=$(wc -c < "$binary" | tr -d ' ')
  ok "UPX compression complete: $binary (${before} -> ${after} bytes)"
}

package_binary() {
  binary="$1"
  goos="$2"
  goarch="$3"
  package_name="artex-${LANTERN_BUILD_VERSION}-${goos}-${goarch}"
  package_root="${LANTERN_PACKAGE_DIR}/${package_name}"
  archive="${LANTERN_PACKAGE_DIR}/${package_name}.zip"

  command -v zip >/dev/null 2>&1 || die "packaging requires zip"
  rm -rf "$package_root" "$archive"
  mkdir -p "$package_root"
  cp "$binary" "$package_root/"
  # The supervisor startup script is the official entry point: the one-click update in the UI relies on it
  # to restart the process after exit. Running the artex binary directly would leave it down after an update.
  # Ship only the variant matching the target OS.
  if [ "$goos" = "windows" ]; then
    cp start.bat "$package_root/"
  else
    cp start.sh "$package_root/"
    chmod +x "$package_root/start.sh"
  fi
  cp -R skills "$package_root/"
  cp config.example.json "$package_root/"
  if [ -f README.md ]; then cp README.md "$package_root/"; fi
  (cd "$LANTERN_PACKAGE_DIR" && zip -q -r -9 "$(basename "$archive")" "$(basename "$package_root")")
  rm -rf "$package_root"
  ok "Release archive: $archive"
}

build_target() {
  target="$1"
  case "$target" in
    */*) ;;
    *) die "invalid target: $target (must be OS/ARCH)" ;;
  esac
  goos="${target%%/*}"
  goarch="${target##*/}"
  case "$goos" in
    linux|darwin|windows) ;;
    *) die "unsupported OS: $goos (supported: linux, darwin, windows)" ;;
  esac

  binary_name="artex"
  [ "$goos" = "windows" ] && binary_name="artex.exe"
  if [ -n "${LANTERN_OUTPUT:-}" ] && [ "$LANTERN_RELEASE" != "1" ]; then
    output="$LANTERN_OUTPUT"
  else
    output="${LANTERN_OUTPUT_DIR}/artex-${goos}-${goarch}/${binary_name}"
  fi
  mkdir -p "$(dirname "$output")"

  info "Building ${goos}/${goarch}, version ${LANTERN_BUILD_VERSION}"
  GOSUMDB="$LANTERN_GOSUMDB" \
  CGO_ENABLED=0 \
  GOOS="$goos" \
  GOARCH="$goarch" \
  go build \
    -tags embedui \
    -trimpath \
    -ldflags "-s -w -buildid= -X main.version=${LANTERN_BUILD_VERSION}" \
    -o "$output" \
    ./cmd/artex

  compress_binary "$output" "$goos"
  if command -v file >/dev/null 2>&1; then file "$output"; fi
  if [ "$LANTERN_PACKAGE" = "1" ]; then package_binary "$output" "$goos" "$goarch"; fi
  ok "Build complete: $output"
}

write_checksums() {
  [ "$LANTERN_PACKAGE" = "1" ] || return 0
  checksum_file="$LANTERN_PACKAGE_DIR/SHA256SUMS"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$LANTERN_PACKAGE_DIR" && for archive in *.zip; do sha256sum "$archive"; done > "$(basename "$checksum_file")")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$LANTERN_PACKAGE_DIR" && for archive in *.zip; do shasum -a 256 "$archive"; done > "$(basename "$checksum_file")")
  else
    warn "sha256sum or shasum not found; skipping SHA256SUMS"
    return 0
  fi
  ok "Checksum file: $checksum_file"
}

mkdir -p "$LANTERN_OUTPUT_DIR"
if [ "$LANTERN_PACKAGE" = "1" ]; then mkdir -p "$LANTERN_PACKAGE_DIR"; fi

old_ifs="$IFS"
IFS=','
read -r -a targets <<< "$LANTERN_TARGETS"
IFS="$old_ifs"
[ "${#targets[@]}" -gt 0 ] || die "LANTERN_TARGETS cannot be empty"
for target in "${targets[@]}"; do
  target="${target//[[:space:]]/}"
  [ -n "$target" ] || continue
  build_target "$target"
done

if [ "$LANTERN_PACKAGE" = "1" ]; then
  write_checksums
  info "Release packages written to: $LANTERN_PACKAGE_DIR"
fi
