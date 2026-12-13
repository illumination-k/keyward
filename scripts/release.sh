#!/usr/bin/env bash
# Tag main as a release and push the tag; .github/workflows/release.yml
# builds, attests and publishes it.
set -euo pipefail

v="${1:-}"
[[ "$v" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "usage: mise run release v1.2.3" >&2; exit 1; }
[ "$(git branch --show-current)" = main ] || { echo "release from main" >&2; exit 1; }
git diff --quiet HEAD || { echo "working tree is dirty" >&2; exit 1; }
git fetch -q origin main --tags
[ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] || { echo "main is not in sync with origin/main" >&2; exit 1; }
if git rev-parse -q --verify "refs/tags/$v" >/dev/null; then echo "$v already exists" >&2; exit 1; fi

git tag -a "$v" -m "$v"
git push origin "$v"
echo "pushed $v; watch it with: gh run list --workflow release.yml"
