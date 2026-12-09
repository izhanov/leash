# syntax=docker/dockerfile:1

# Two images from one file:
#   docker build -t leashd .                 # the daemon, for deploy/k8s
#   docker build --target dev -t leash-dev . # the toolchain for "make docker-<target>"
#
# The Go module and build caches and the apt cache are BuildKit cache
# mounts: they stay on the build machine between builds and never end up
# in an image.

ARG GO_VERSION=1.27.0

# The toolchain of CI: Ubuntu 24.04 and its clang, so that "make
# docker-generate" lays the BPF programs out as the CI check expects.
FROM ubuntu:24.04 AS dev
ARG GO_VERSION
ARG TARGETARCH
ENV DEBIAN_FRONTEND=noninteractive
# Keep the downloaded packages for the cache mount: the image deletes them.
RUN rm -f /etc/apt/apt.conf.d/docker-clean \
 && echo 'Binary::apt::APT::Keep-Downloaded-Packages "true";' > /etc/apt/apt.conf.d/keep-cache
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    apt-get update -q \
 && apt-get install -y -q --no-install-recommends \
      build-essential make git curl ca-certificates clang llvm
RUN curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${TARGETARCH}.tar.gz" | tar -C /usr/local -xz
ENV PATH=/usr/local/go/bin:/root/go/bin:$PATH
# The repository is mounted from the host, owned by another user.
RUN git config --global --add safe.directory '*'

# The BPF objects are committed: building the daemon needs only Go, and
# cross-compiles on the build machine for the target's architecture.
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION} AS build
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
# go.mod and go.sum first: the modules are fetched again only when they change.
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH \
    go build -ldflags "-s -w -X main.version=${VERSION}" -o /leashd ./cmd/leashd

# Static binary, CA certificates for the collector, nothing else. Runs as
# root: loading BPF programs needs it (see deploy/k8s).
FROM gcr.io/distroless/static-debian12
COPY --from=build /leashd /usr/local/bin/leashd
ENTRYPOINT ["/usr/local/bin/leashd"]
