#!/usr/bin/env bash
# The threat-feed branch for the feed workflows, without switching the main checkout:
#   tools/feed_branch.sh checkout DIR          the branch's files into DIR (empty if the branch does not exist yet)
#   tools/feed_branch.sh push DIR MESSAGE      DIR as the branch's next commit, pushed as a fast-forward
# The parent commit is kept in DIR.parent between the two, so a concurrent change makes the push fail.
set -euo pipefail
cmd=$1
dir=$(realpath -m "$2")
GIT_DIR=$(git rev-parse --absolute-git-dir)
export GIT_DIR
export GIT_INDEX_FILE="${RUNNER_TEMP:-/tmp}/threat-feed.index"
rm -f "$GIT_INDEX_FILE"
case $cmd in
  checkout)
    mkdir -p "$dir"
    if git fetch -q origin threat-feed 2>/dev/null; then
      git rev-parse FETCH_HEAD > "$dir.parent"
      git read-tree FETCH_HEAD
      (cd "$dir" && git -c core.autocrlf=false --work-tree=. checkout-index -a -f)
    else
      : > "$dir.parent"
    fi
    ;;
  push)
    parent=$(cat "$dir.parent")
    (cd "$dir" && git -c core.autocrlf=false --work-tree=. add -A .)
    tree=$(git write-tree)
    if [ -n "$parent" ] && [ "$(git rev-parse "$parent^{tree}")" = "$tree" ]; then
      echo "threat-feed: nothing changed"
      exit 0
    fi
    export GIT_AUTHOR_NAME="github-actions[bot]" GIT_AUTHOR_EMAIL="41898282+github-actions[bot]@users.noreply.github.com"
    export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME" GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"
    commit=$(git commit-tree "$tree" ${parent:+-p "$parent"} -m "$3")
    git push origin "$commit:refs/heads/threat-feed"
    ;;
  *)
    echo "usage: $0 checkout|push DIR [MESSAGE]" >&2
    exit 2
    ;;
esac
