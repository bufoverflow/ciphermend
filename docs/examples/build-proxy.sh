#!/bin/sh
# Run on a trusted builder with Docker Buildx and a containerd image store.
# This historical fixture covers the two x/crypto versions used by the offline
# dependency planner test. Actual projects need their full reviewed graphs.
#
#   image=$(sh docs/examples/build-proxy.sh)
#   printf '%s\n' "$image"
#
# Supply the printed name@sha256 digest to the controller as its worker image.
# Workers use --pull=never. To preload a separate host without a registry,
# transfer the archive through a trusted channel and verify the original digest
# on that host. Keep the original digest in trusted deployment configuration.
#
#   docker image save -o validator.tar localhost/ciphermend-validator:go1.25.14-crypto
#   docker image load -i validator.tar
#   docker image inspect "$image"
#
# An engine that loses the digest during import cannot run this job safely.
# See https://docs.docker.com/build/concepts/context/#empty-context and
# https://go.dev/ref/mod#authenticating for context and checksum semantics.
set -eu

repo=localhost/ciphermend-validator
tag=$repo:go1.25.14-crypto
# An empty filesystem context prevents local source and Go settings from
# entering the build. No modules from a user-controlled manifest are requested.
docker buildx build --platform=linux/amd64 --provenance=false --no-cache \
    --load --tag "$tag" - >&2 <<'DOCKERFILE'
FROM docker.io/library/golang@sha256:c268a04d59aea0b180ed9946a658cfab9e7b3391dc90eed6e4969ccff98c851f AS toolchain
FROM toolchain AS fetch
ENV GOENV=off GOWORK=off GOTOOLCHAIN=local GOVCS=*:off \
    GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org \
    GONOSUMDB=none GONOPROXY=none GOMODCACHE=/downloads
RUN set -eu; \
    test "$(go env GOVERSION)" = go1.25.14; \
    for version in v0.30.0 v0.35.0; do \
        mkdir -p "/graphs/$version"; cd "/graphs/$version"; \
        go mod init example.invalid/fixture; \
        go mod edit -go=1.25.0 -require="golang.org/x/crypto@$version"; \
        go mod download all; \
        go mod verify; \
        grep -F "golang.org/x/crypto $version h1:" go.sum; \
    done

# Check each graph as the worker UID, using a fresh cache and the previously
# authenticated checksums. The release stage contains only the module proxy.
FROM toolchain AS check
COPY --from=fetch /downloads/cache/download/golang.org/ /opt/proxy/golang.org/
COPY --from=fetch /graphs/ /graphs/
ENV GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=file:///opt/proxy \
    GOSUMDB=off HOME=/tmp GOPATH=/tmp/go
USER 65534:65534
RUN --network=none set -eu; \
    for version in v0.30.0 v0.35.0; do \
        mkdir "/tmp/$version"; cd "/tmp/$version"; \
        cp "/graphs/$version/go.mod" "/graphs/$version/go.sum" .; \
        go mod download all; \
        go mod verify; \
        cmp "/graphs/$version/go.sum" go.sum; \
    done
FROM toolchain
COPY --from=check /opt/proxy/ /opt/proxy/
DOCKERFILE

# A Docker config ID is different from a repository manifest digest.
refs=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$tag")
image=$(printf '%s\n' "$refs" | grep -E "^$repo@sha256:[a-f0-9]{64}$" | head -n 1)
if [ -z "$image" ]; then
    echo 'No local repository digest. Use a Docker engine with a containerd image store.' >&2
    exit 1
fi
docker image inspect "$image" >/dev/null
printf '%s\n' "$image"
