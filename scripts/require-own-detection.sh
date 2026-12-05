#!/bin/sh
# Refuse to release while the vendored third-party detection engine is in the tree.
# Usage: require-own-detection.sh [ROOT]   (default: the repository root)
root="${1:-$(dirname "$0")/..}"
if [ -e "$root/vendor/secrets_scanner" ]; then
  echo "vendor/secrets_scanner is still in the tree: no release may be published until it is removed" >&2
  exit 1
fi
