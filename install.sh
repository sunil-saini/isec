#!/bin/sh
# Installs or upgrades isec: curl -fsSL https://raw.githubusercontent.com/sunil-saini/isec/main/install.sh | sh
#
#   ISEC_VERSION=v0.1.0   a specific release (default: latest)
#   BINDIR=/some/dir      where the binary goes (default: ~/.local/bin)
#   ISEC_NO_PLUGIN=1      skip the Claude Code / Codex / Antigravity plugin

set -eu

REPO="sunil-saini/isec"
BINDIR="${BINDIR:-$HOME/.local/bin}"

die() { echo "isec install: $*" >&2; exit 1; }

latest() {
  # The redirect target names the tag, and unlike the API it isn't rate limited.
  url=$(curl --proto '=https' -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest") ||
    die "cannot reach github.com/$REPO"
  case "$url" in
    */releases/tag/*) echo "${url##*/}" ;;
    *) die "no release found" ;;
  esac
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

main() {
  case "$(uname -s)" in
    Darwin) os=darwin ;;
    Linux) os=linux ;;
    *) die "unsupported OS: $(uname -s)" ;;
  esac
  case "$(uname -m)" in
    x86_64 | amd64) arch=amd64 ;;
    arm64 | aarch64) arch=arm64 ;;
    *) die "unsupported architecture: $(uname -m)" ;;
  esac

  tag="${ISEC_VERSION:-$(latest)}"
  [ -n "$tag" ] || exit 1
  case "$tag" in
    *[!v0-9.]*) die "not a release: $tag (expected a version like v0.1.0)" ;;
    v[0-9]*.[0-9]*.[0-9]*) ;;
    *) die "not a release: $tag (expected a version like v0.1.0)" ;;
  esac
  archive="isec_${os}_${arch}.tar.gz"
  base="https://github.com/$REPO/releases/download/$tag"

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  echo "downloading isec $tag ($os/$arch)"
  curl --proto '=https' -fsSL "$base/$archive" -o "$tmp/$archive" || die "download failed: $base/$archive"
  curl --proto '=https' -fsSL "$base/checksums.txt" -o "$tmp/checksums.txt" || die "download failed: $base/checksums.txt"
  want=$(awk -v f="$archive" '$2 == f { print $1 }' "$tmp/checksums.txt")
  [ -n "$want" ] && [ "$want" = "$(sha256 "$tmp/$archive")" ] || die "checksum mismatch for $archive"

  tar -xzf "$tmp/$archive" -C "$tmp" isec
  mkdir -p "$BINDIR"
  install -m 755 "$tmp/isec" "$BINDIR/isec"
  echo "installed $BINDIR/isec"

  if [ -z "${ISEC_NO_PLUGIN:-}" ]; then
    # stdin is this script under curl | sh, so ask on the terminal when there is one.
    if (: </dev/tty) 2>/dev/null; then tty=/dev/tty; else tty=/dev/null; fi
    "$BINDIR/isec" plugin install <"$tty" || echo "retry later with: isec plugin install" >&2
  fi

  case ":$PATH:" in
    *":$BINDIR:"*) ;;
    *) echo "add it to PATH: export PATH=\"$BINDIR:\$PATH\"" ;;
  esac
  echo "next: isec doctor"
}

# Called last so a truncated download runs nothing.
main
