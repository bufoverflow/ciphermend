#!/bin/sh
# Build locally from the operator-reviewed archive list without registry publication.
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/../.." && pwd)
repo=localhost/ciphermend-js
tag=$repo:playwright-1.66.0-ts6
docker buildx build --platform=linux/amd64 --provenance=false \
  --load --tag "$tag" "$root/tools/js-image" >&2
refs=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$tag")
image=$(printf '%s\n' "$refs" | grep -E "^$repo@sha256:[a-f0-9]{64}$" | head -n 1)
if [ -z "$image" ]; then
    echo 'No repository digest. Use Docker with the containerd image store.' >&2
    exit 1
fi
docker image inspect "$image" >/dev/null
printf '%s\n' "$image"
