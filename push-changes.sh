#!/usr/bin/env bash
set -euo pipefail

branch="$(git branch --show-current)"
commit_message="${1:-docs: update project workflow}"

if [[ -z "$branch" ]]; then
  echo "Error: not inside a git repository or no branch is checked out."
  exit 1
fi

printf 'Current branch: %s\n' "$branch"
printf 'Staging all changes...\n'
git add .

printf 'Creating commit with message: %s\n' "$commit_message"
git commit -m "$commit_message" || {
  echo "Nothing to commit. Skipping commit step."
}

printf 'Pushing branch to origin...\n'
git push -u origin "$branch"

echo "Done. Changes are now pushed to $branch."
