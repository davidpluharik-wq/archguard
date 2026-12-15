#!/usr/bin/env bash
# Publish archguard 0.1.0 to github.com/davidpluharik-wq/archguard.
#
# Safe to run twice: each step checks whether it already happened. It never
# force-pushes and never touches any other repository.

set -euo pipefail

cd "$(dirname "$0")"

REPO="davidpluharik-wq/archguard"
DESCRIPTION="Offline tar and zip archive safety auditor: path traversal, absolute paths, link escapes, setuid bits, duplicate entries, zip bombs and unsupported entries."
TOPICS='{"names":["archive","tar","zip","security","supply-chain","path-traversal","zip-bomb","cli"]}'
TAG="v0.1.0"

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()  { printf '  ok  %s\n' "$*"; }
skip() { printf '  --  %s\n' "$*"; }

say "Checking local repository"
if [ "$(git branch --show-current)" != "main" ] || [ -n "$(git status --porcelain)" ]; then
  echo "  Publish requires main with all changes committed." >&2
  exit 1
fi
EXPECTED_REMOTE="https://github.com/$REPO.git"
if [ "$(git remote get-url --push origin)" != "$EXPECTED_REMOTE" ]; then
  echo "  Expected origin push URL: $EXPECTED_REMOTE" >&2
  exit 1
fi
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  if [ "$(git rev-parse "$TAG^{commit}")" != "$(git rev-parse HEAD)" ]; then
    echo "  $TAG points to a different commit; review the release version before publishing." >&2
    exit 1
  fi
fi

say "Checking authentication"
LOGIN=$(gh api user --jq .login)
if [ "$LOGIN" != "davidpluharik-wq" ]; then
  echo "  Logged in as $LOGIN, expected davidpluharik-wq." >&2
  echo "  Run: gh auth login -h github.com" >&2
  exit 1
fi
ok "authenticated as $LOGIN"

say "Checking the repository exists"
if gh repo view "$REPO" >/dev/null 2>&1; then
  ok "repository exists"
else
  gh repo create "$REPO" --public --description "$DESCRIPTION"
  ok "created public repository $REPO"
fi

say "Pushing main"
git push -u origin main
ok "main pushed"

say "Setting repository metadata"
gh api -X PATCH "repos/$REPO" -f description="$DESCRIPTION" >/dev/null
ok "description set"
gh api -X PUT "repos/$REPO/topics" --input - <<<"$TOPICS" >/dev/null
ok "8 topics set"

say "Tagging $TAG"
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  skip "tag $TAG already exists locally"
else
  git tag -a "$TAG" -m "archguard 0.1.0"
  ok "tagged $TAG"
fi
git push origin "$TAG"
ok "tag pushed"

say "Creating the release"
if gh release view "$TAG" -R "$REPO" >/dev/null 2>&1; then
  skip "release $TAG already exists"
else
  gh release create "$TAG" --verify-tag -R "$REPO" --title "archguard 0.1.0" --notes-file - <<'NOTES'
First release. Offline tar and zip archive safety auditor: path traversal, absolute paths,
link escapes, setuid bits, duplicate entries, zip bombs and unsupported entries.

### What it does

- `archguard audit ARCHIVE [--max-entries N] [--max-uncompressed BYTES] [--max-ratio RATIO] [--json]`:
  inspect tar and zip metadata read-only; never extracts or modifies the archive.
- Finding codes: `path-traversal`, `absolute-path`, `symlink-escape`, `hardlink-escape`,
  `setuid`, `duplicate-entry`, `encrypted-entry`, `unsupported-entry`, plus archive-level
  `too-many-entries`, `large-uncompressed` and `high-compression-ratio` warnings.
- Text output with escaped entry names or JSON (accepted before or after `audit`); exits
  0 when clean, 1 on any error or warning finding, 2 on bad arguments or unreadable input.
- Deterministic example archives, README drift check and Python 3.9 compatibility guard.

### Notes

- Python 3.9+, zero runtime dependencies (stdlib `zipfile` and `tarfile` only),
  172 unit tests, MIT licensed.
- Symlink escapes are checked lexically; regular zip entries are never decompressed, and
  link targets are read with a 4096-byte cap. Resource limits are evaluated after metadata
  is read, so use an outer resource limit for hostile archives.
NOTES
  ok "release published"
fi

say "Done"
printf '  repo     https://github.com/%s\n' "$REPO"
printf '  release  https://github.com/%s/releases/tag/%s\n' "$REPO" "$TAG"
printf '  actions  https://github.com/%s/actions\n' "$REPO"
cat <<'NEXT'

Next: wait for CI to finish on Python 3.9, 3.11, 3.13 and 3.14. Once it is green,
add this line under the first heading in README.md and commit:

  [![CI](https://github.com/davidpluharik-wq/archguard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidpluharik-wq/archguard/actions/workflows/ci.yml)

Only add the badge if the run passed; a red badge is worse than no badge.
NEXT
