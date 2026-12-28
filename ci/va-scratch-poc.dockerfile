ARG BUILDER=golang:1.27.4-bookworm

# Keep the vendor input identical to the production Dockerfiles. BuildKit uses
# the supplied vendor context when CI provides one and otherwise downloads
# modules in the builder stage.
FROM scratch AS vendor

FROM --platform=$BUILDPLATFORM ${BUILDER} AS builder
WORKDIR /app
ARG BUILDKIT_SBOM_SCAN_STAGE=true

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

ARG TARGETARCH
ARG SHA1VER=
ARG VERSION=

RUN --mount=type=cache,target=/root/.cache/go-build \
    now=$(TZ=GMT date +"%Y-%m-%dT%H:%M:%SZ") && \
    CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH \
    go build \
      -tags nopkcs11 \
      -ldflags "-w -s -X main.version=$VERSION -X main.sha1ver=$SHA1VER -X main.buildTime=$now" \
      -o va \
      backend/cmd/va/main.go

RUN printf 'root:x:0:0:root:/root:/sbin/nologin\nnonroot:x:65532:65532:nonroot:/:/sbin/nologin\n' \
      > /tmp/passwd && \
    printf 'root:x:0:\nnonroot:x:65532:\n' > /tmp/group

# The final image intentionally contains only the application, the CA bundle
# used by x509.SystemCertPool, and the minimal non-root identity files needed
# by libraries that resolve the current user or group. No Debian package
# database, shell, loader, or package manager is copied.
FROM scratch
COPY --from=builder /app/va /va
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /tmp/passwd /etc/passwd
COPY --from=builder /tmp/group /etc/group
USER 65532:65532
CMD ["/va"]
