ARG BUILDER=golang:1.27.3-bookworm

# Optional pre-vendored dependencies. CI runs `go mod vendor` once and passes
# the result with `--build-context vendor=./vendor`, which replaces this empty
# stage; plain `docker build` falls back to downloading modules.
FROM scratch AS vendor

# Pinned to the runner platform: Go cross-compiles the target architecture
# natively instead of emulating the whole toolchain with QEMU.
FROM --platform=$BUILDPLATFORM ${BUILDER} AS builder
WORKDIR /app
# Instruct BuildKit's Syft scanner to also generate an SBOM attestation for
# this intermediate stage (in addition to the default final-stage scan).
ARG BUILDKIT_SBOM_SCAN_STAGE=true

# Dependencies are resolved before the sources are copied, so this layer is
# reused across code changes, version bumps and target architectures. A
# provided vendor tree is used as is (go build picks vendor/ up automatically);
# otherwise the empty vendor stage is copied and modules are downloaded.
COPY go.mod go.sum ./
COPY --from=vendor / vendor/
RUN if [ -f vendor/modules.txt ]; then \
      echo "Using provided vendor directory"; \
    else \
      rm -rf vendor && go mod download; \
    fi

COPY core core
COPY shared shared
COPY sdk sdk
COPY backend backend
COPY docs docs
COPY engines engines
COPY monolithic monolithic
COPY connectors connectors

# Declared after the dependency layer so they do not bust its cache.
ARG TARGETARCH
ARG SHA1VER= # set by build script
ARG VERSION= # set by build script

RUN --mount=type=cache,target=/root/.cache/go-build \
    now=$(TZ=GMT date +"%Y-%m-%dT%H:%M:%SZ") && \
    CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH \
    go build \
      -ldflags "-w -s -X main.version=$VERSION -X main.sha1ver=$SHA1VER -X main.buildTime=$now" \
      -o goose-lamassu \
      engines/storage/postgres/cmd/goose-lamassu/main.go

# gcr.io/distroless/static-debian13:nonroot provides:
#   - a minimal (~2 MB) static-binary runtime with CA certificates and tzdata included
#     (covers TLS connections to PostgreSQL and time zone handling)
#   - a pre-configured non-root user (UID/GID 65532) with no shell or package manager
# Usage: docker run <image> "<pg-conn-string>" <command> [args...]
#   e.g. docker run <image> "host=localhost user=postgres dbname=ca sslmode=disable" up
FROM gcr.io/distroless/static-debian13:nonroot
COPY LICENSE NOTICE LICENSING.md /licenses/
COPY --from=builder /app/goose-lamassu /goose-lamassu
ENTRYPOINT ["/goose-lamassu"]
