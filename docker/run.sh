#!/usr/bin/env bash
# Run a command inside the recfg compile image with the project mounted at /work.
#   docker/run.sh                      -> interactive shell
#   docker/run.sh scripts/build_testprogs.sh
set -euo pipefail

IMAGE="recfg-compile"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker build --platform linux/amd64 -t "$IMAGE" -f "$ROOT/docker/Dockerfile" "$ROOT/docker"
fi

if [ $# -eq 0 ]; then
  exec docker run --rm -it --platform linux/amd64 -v "$ROOT:/work" "$IMAGE" bash
else
  exec docker run --rm --platform linux/amd64 -v "$ROOT:/work" "$IMAGE" "$@"
fi
