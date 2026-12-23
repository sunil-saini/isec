#!/usr/bin/env bash
# Publishes a release from this machine: GitHub release, binaries and the Homebrew cask.
#
#   ./release.sh                      asks for patch, minor or major
#   ./release.sh patch|minor|major
#   ./release.sh outdated             lists the scanners that have a newer version
#   ./release.sh publish              retries when the tag is pushed but publishing failed
#
# Needs Go, Docker, goreleaser 2.20 or newer, and gh logged in with write access to the
# Homebrew tap.

set -euo pipefail
cd "$(dirname "$0")"

REPO="sunil-saini/isec"
MANIFEST=".claude-plugin/plugin.json"
PINS="internal/tools/tools.go"

die() { echo "release: $*" >&2; exit 1; }
step() { printf '\n== %s\n' "$*"; }

bump() { # bump <version> <patch|minor|major>
  local major minor patch
  IFS=. read -r major minor patch <<<"$1"
  case "$2" in
    major) echo "$((major + 1)).0.0" ;;
    minor) echo "$major.$((minor + 1)).0" ;;
    patch) echo "$major.$minor.$((patch + 1))" ;;
    *) die "pick patch, minor or major" ;;
  esac
}

# tags <image without tag>: every tag in its registry
tags() {
  local host=registry-1.docker.io auth="https://auth.docker.io/token?service=registry.docker.io" repo=$1 token
  case "$repo" in
    ghcr.io/*) host=ghcr.io repo=${repo#ghcr.io/} auth="https://ghcr.io/token?service=ghcr.io" ;;
    */*) ;;
    *) repo="library/$repo" ;;
  esac
  token=$(curl -fsS --retry 3 -m 20 "$auth&scope=repository:$repo:pull" | sed -n 's/.*"token": *"\([^"]*\)".*/\1/p')
  curl -fsS --retry 3 -m 60 -H "Authorization: Bearer $token" "https://$host/v2/$repo/tags/list?n=10000" | tr -d '[]{}" \n' | tr ',' '\n'
}

# outdated prints a line per tool with a newer version of the same form (26.12.0.1-community
# matches 27.1.0.2-community, not 27-enterprise), and fails when there is any.
outdated() {
  local name ref current newest form found=0
  while read -r name ref; do
    case "$ref" in
      *@v*)
        current=${ref#*@}
        newest=$(go list -m -f '{{.Version}}' "$(echo "${ref%@*}" | sed 's#/cmd/.*##')@latest" 2>/dev/null) || newest=""
        ;;
      *)
        ref=${ref%@*}
        current=${ref##*:}
        form=$(echo "$current" | sed 's/\./\\./g; s/[0-9][0-9]*/[0-9]+/g')
        newest=$(tags "${ref%:*}" 2>/dev/null | sed 's/^tags://' | grep -Ex "$form" | sort -V | tail -n 1) || newest=""
        ;;
    esac
    if [[ -z "$newest" ]]; then
      echo "  ? $name $current: could not look up the newest version"
      found=1
    elif [[ "$newest" != "$current" ]] && [[ "$(printf '%s\n%s\n' "$current" "$newest" | sort -V | tail -n 1)" = "$newest" ]]; then
      if [[ "$name" = Postgres ]]; then
        echo "  · Postgres $newest is out; stay on $current until SonarQube supports it (moving needs a purge)"
        continue
      fi
      echo "  ↑ $name $current → $newest"
      case "$ref" in
        *@v*) ;;
        *) echo "      ${ref%:*}:$newest@$(docker buildx imagetools inspect "${ref%:*}:$newest" --format '{{.Manifest.Digest}}' 2>/dev/null || echo "digest not found")" ;;
      esac
      found=1
    fi
  done < <(sed -n 's/^[[:space:]]*\([A-Z][A-Za-z]*\) *= "\(.*\)"$/\1 \2/p' "$PINS")
  return "$found"
}

if [[ "${1:-}" = outdated ]]; then
  outdated && echo "every version in $PINS is the newest"
  exit 0
fi

for tool in gh git go docker goreleaser; do
  command -v "$tool" >/dev/null || die "$tool is not installed"
done
[[ "$(git branch --show-current)" = main ]] || die "switch to main first"
[[ -z "$(git status --porcelain)" ]] || die "commit or stash the local changes first"
git fetch --quiet --tags origin main
[[ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ]] || die "main differs from origin/main; pull or push first"
[[ "$(gh repo view "$REPO" --json visibility --jq .visibility)" = PUBLIC ]] || die "$REPO is private, so nobody could download the release"
GITHUB_TOKEN=$(gh auth token) || die "log in first: gh auth login"
export GITHUB_TOKEN

publish() {
  step "publish $1"
  goreleaser release --clean || die "$1 is pushed but not published; fix the problem, then run: ./release.sh publish"
  echo
  echo "released: https://github.com/$REPO/releases/tag/$1"
}

latest=$(git tag --list 'v*' --sort=-v:refname | head -n 1)
if [[ "${1:-}" = publish ]]; then
  tag=$(git describe --exact-match --tags 2>/dev/null) || die "the current commit has no release tag"
  publish "$tag"
  exit
fi
if [[ -z "$latest" ]]; then
  version=$(sed -n 's/.*"version": "\(.*\)".*/\1/p' "$MANIFEST")
  echo "first release: v$version"
else
  current=${latest#v}
  kind=${1:-}
  if [[ -z "$kind" ]]; then
    echo "current version: $latest"
    for k in patch minor major; do echo "  $k: v$(bump "$current" "$k")"; done
    read -r -p "patch, minor or major? " kind || true
  fi
  version=$(bump "$current" "$kind")
fi
tag="v$version"

step "scanner versions"
if ! outdated; then
  read -r -p "Release $tag with these versions anyway? [y/N] " answer || true
  [[ "$answer" = y ]] || die "stopped; upgrade them in $PINS"
fi

step "tests"
go vet ./...
go test ./...
step "isec on itself"
go run . scan --full
step "trial build"
goreleaser check
goreleaser build --snapshot --clean

echo
read -r -p "Publish $tag to GitHub and Homebrew? [y/N] " answer || true
[[ "$answer" = y ]] || die "cancelled; nothing was published"

# Agents only offer a plugin update when this version changes.
sed -i.bak "s/\"version\": \".*\"/\"version\": \"$version\"/" "$MANIFEST" && rm "$MANIFEST.bak"
if ! git diff --quiet -- "$MANIFEST"; then
  git commit --quiet -m "chore: release $tag" -- "$MANIFEST"
fi
git tag -a "$tag" -m "$tag"
git push --atomic origin main "$tag"

publish "$tag"
