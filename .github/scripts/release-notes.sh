#!/usr/bin/env bash
# Writes the body of release <tag> to stdout, for publish.yml.
#
#   release-notes.sh <tag> <sha> <repo> <ghcr image> <docker hub image>
#
# Sections, each only when it has something in it:
#   1. The merged pull request's description, minus its "Test plan" section
#      (a reviewer checklist, not release content).
#   2. Docker pull commands for this version's images.
#   3. Every commit since the previous release, oldest first, as a list of
#      subjects; the subjects carry the x.y.z each commit bumped to.
#   4. GitHub's generated notes (pull requests, new contributors, and the
#      full-changelog compare link), for the same range.
#
# Needs: gh (GH_TOKEN), git with full history and tags (fetch-depth: 0).
set -euo pipefail

TAG=$1 SHA=$2 REPO=$3 GHCR=$4 HUB=$5
VERSION=${TAG#v}

# Latest published release before this one (PREVIOUS_TAG overrides, for a
# local dry run); empty on the first release.
PREV=${PREVIOUS_TAG:-$(gh api "repos/${REPO}/releases/latest" --jq '.tag_name' 2>/dev/null || true)}
if [ -n "$PREV" ] && ! git rev-parse -q --verify "refs/tags/${PREV}" > /dev/null; then
  git fetch -q origin "refs/tags/${PREV}:refs/tags/${PREV}" || PREV=""
fi

# 1. Pull request description.
PR_BODY=$(gh api "repos/${REPO}/commits/${SHA}/pulls" --jq '.[0].body // empty' 2>/dev/null || true)
if [ -n "$PR_BODY" ]; then
  printf '%s\n' "$PR_BODY" | tr -d '\r' | awk '
    /^## +Test plan/ { skip = 1; next }
    /^## / { skip = 0 }
    !skip' | sed -e :a -e '/^\n*$/{$d;N;ba' -e '}'
  echo
fi

# 2. Images.
cat <<NOTES
## Docker images

\`\`\`
docker pull ${GHCR}:${VERSION}
docker pull ${HUB}:${VERSION}
\`\`\`

Both are multi-arch (amd64, arm64); \`latest\` points at this release.

NOTES

# 3. Commits since the previous release.
RANGE=${PREV:+${PREV}..}${SHA}
COMMITS=$(git log --reverse --no-merges --format='- %s (%h)' "$RANGE")
if [ -n "$COMMITS" ]; then
  echo "## Commits${PREV:+ since ${PREV}}"
  echo
  printf '%s\n' "$COMMITS"
  echo
fi

# 4. GitHub's generated notes.
ARGS=(-f "tag_name=${TAG}" -f "target_commitish=${SHA}")
[ -n "$PREV" ] && ARGS+=(-f "previous_tag_name=${PREV}")
GENERATED=$(gh api "repos/${REPO}/releases/generate-notes" "${ARGS[@]}" --jq '.body' 2>/dev/null || true)
if [ -n "$GENERATED" ]; then
  printf '%s\n' "$GENERATED"
fi
