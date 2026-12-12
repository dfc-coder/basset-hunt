#!/bin/sh
# Install a Basset release binary on Linux or macOS: downloads it, checks its SHA-256 and copies it to a directory.
# Usage: install.sh [--version vX.Y.Z] [DIR]      (DIR defaults to ~/.local/bin; no sudo is used)
# The whole script is inside main so a download cut short never runs half of it.
set -eu

DEFAULT_VERSION="v0.2.0-beta.1"
REPO="dfc-coder/basset-hunt"

fail() {
  echo "install.sh: $*" >&2
  exit 1
}

target() {
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64 | Linux-amd64) echo x86_64-unknown-linux-gnu ;;
    Linux-aarch64 | Linux-arm64) echo aarch64-unknown-linux-gnu ;;
    Darwin-x86_64) echo x86_64-apple-darwin ;;
    Darwin-arm64 | Darwin-aarch64) echo aarch64-apple-darwin ;;
    *) fail "no prebuilt binary for $(uname -s) $(uname -m); on Windows download the .zip from the release page" ;;
  esac
}

# Exit 0 when the checksum file in the current directory matches its archive.
check_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "$1" >/dev/null
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c "$1" >/dev/null
  else
    fail "sha256sum or shasum is required to verify the download"
  fi
}

main() {
  version="$DEFAULT_VERSION"
  dir="${HOME:?HOME is not set}/.local/bin"
  while [ $# -gt 0 ]; do
    case "$1" in
      --version) [ $# -ge 2 ] || fail "--version needs a value"; version="$2"; shift 2 ;;
      -*) fail "unknown option: $1" ;;
      *) dir="$1"; shift ;;
    esac
  done
  # The tag becomes part of a URL, so only a plain release tag is accepted.
  printf '%s' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' \
    || fail "version must look like v0.2.0 or v0.2.0-beta.1"

  name="basset-${version#v}-$(target)"
  base="${BASSET_RELEASE_BASE:-https://github.com/$REPO/releases/download/$version}"
  proto='=https'
  [ -z "${BASSET_RELEASE_BASE:-}" ] || proto='=https,file'

  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT INT TERM
  cd "$tmp"
  for file in "$name.tar.gz" "$name.tar.gz.sha256"; do
    curl --fail --silent --show-error --location --proto "$proto" --output "$file" "$base/$file" \
      || fail "could not download $base/$file"
  done
  check_sha256 "$name.tar.gz.sha256" || fail "checksum mismatch for $name.tar.gz; nothing was installed"
  tar xzf "$name.tar.gz"
  [ -f "$name/basset" ] || fail "the archive does not contain $name/basset"

  mkdir -p "$dir"
  install -m 755 "$name/basset" "$dir/basset"
  echo "installed $("$dir/basset" --version) at $dir/basset"
  case ":$PATH:" in
    *":$dir:"*) ;;
    *) echo "note: $dir is not in your PATH" >&2 ;;
  esac
}

main "$@"
