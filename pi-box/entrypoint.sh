#!/usr/bin/env bash
set -euo pipefail

# Seed ephemeral writable workspace from read-only template if empty.
if [ ! -f /sandbox/work/.seeded ]; then
  cp -a /opt/workspace-seed/. /sandbox/work/
  cd /sandbox/work
  if [ ! -d .git ]; then
    git init -q
    git config user.name "tko-agent[bot]"
    git config user.email "362310087+tko-agent[bot]@users.noreply.github.com"
    git add -A
    git commit -q -m "seed: initial workspace"
  fi
  touch /sandbox/work/.seeded
fi

exec "$@"
