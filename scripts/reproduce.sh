#!/bin/sh
# Build the pinned clean-room image and run the gate inside it.
# Usage: sh scripts/reproduce.sh
set -eu
cd "$(dirname "$0")/.."
EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
IMAGE="${BUBBLE_GATE_IMAGE:-algovoi-bubble-gate}"
docker build --build-arg "SOURCE_DATE_EPOCH=$EPOCH" -t "$IMAGE" .
docker run --rm "$IMAGE"
