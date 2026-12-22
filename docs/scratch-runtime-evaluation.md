# Scratch runtime evaluation

This document records the proof of concept for issue #930. It is an
investigation only: production Dockerfiles, release workflows, and published
image references are not changed by this work.

## Baseline and scope

The baseline is the commit used to build this branch. Production builds use
`linux/amd64` and `linux/arm64` in
[`.github/workflows/dev-release.yaml`](../.github/workflows/dev-release.yaml)
and
[`.github/workflows/release_finalize.yaml`](../.github/workflows/release_finalize.yaml).

The current static Debian 13 candidates are:

| Image | Build evidence | Runtime notes | Scratch status |
| --- | --- | --- | --- |
| `alerts` | `CGO_ENABLED=0`, `-tags nopkcs11` | System/custom CA, mounted config, AMQP certificates | Candidate |
| `aws-connector` | `CGO_ENABLED=0` | System/custom CA, mounted config | Candidate |
| `ca` | `CGO_ENABLED=0`, `-tags nopkcs11` | System/custom CA, mounted config | Candidate |
| `ca-to-kms-migration` | `CGO_ENABLED=0` | CA, config, possible timezone data | Candidate after timezone check |
| `devmanager` | `CGO_ENABLED=0`, `-tags nopkcs11` | System/custom CA, mounted config | Candidate |
| `dmsmanager` | `CGO_ENABLED=0`, `-tags nopkcs11` | CA, config, `/shared` bundle from init container | Candidate after volume check |
| `lamassu-db-migration` | `CGO_ENABLED=0` | PostgreSQL TLS, config, possible timezone data | Candidate after timezone check |
| `va` | `CGO_ENABLED=0`, `-tags nopkcs11` | CA, custom CA, config, writable CRL storage | POC included |

`kms` and `upgrade-check` are excluded because they use CGO and require glibc
and PKCS#11 libraries. AuthZ is not included in this branch's current
baseline. If task #929 is integrated, add AuthZ to the inventory and validate
its copied preload and JSON assets separately; do not treat that validation as
part of the VA scratch POC.

## Runtime dependencies

The production static images use
`gcr.io/distroless/static-debian13:nonroot` for the CA bundle and UID/GID
65532. The POC in
[`ci/va-scratch-poc.dockerfile`](../ci/va-scratch-poc.dockerfile) keeps the
same Go compilation and copies only:

* `/va`;
* `/etc/ssl/certs/ca-certificates.crt`;
* minimal `/etc/passwd` and `/etc/group` entries for `nonroot` (`65532:65532`).

No Debian package database, shell, dynamic loader, or package manager is
copied. The CA bundle is supplied by the builder image and must be treated as
an explicit build input whose source/version is recorded for a production
decision. The identity files are deliberately minimal: the POC does not copy
the builder's complete account database.

The application still reads `/etc/lamassuiot/config.yml` or
`LAMASSU_CONFIG_FILE`, as implemented by `core/pkg/config/loader.go`. Custom
CA files remain external runtime inputs through the existing `ca_cert_file`
configuration. Kubernetes-mounted configuration, AMQP certificates, and VA
storage are not part of the image and must continue to be mounted by the
chart.

Timezone data has not been copied into the POC. This is intentional: the
runtime smoke test must first demonstrate that VA needs it before a binary
change or an additional filesystem tree is justified.

## Reproducible build

Run from the repository root with Docker Buildx and the required vendor tree:

```sh
COMMIT="$(git rev-parse --short HEAD)"
docker version
docker buildx version

IMAGE="lamassu-va-scratch-poc:${COMMIT}" \
SHA1VER="$(git rev-parse HEAD)" \
VERSION=scratch-poc \
./ci/va-scratch-poc.sh
```

For a second architecture, repeat with:

```sh
PLATFORM=linux/arm64 IMAGE="lamassu-va-scratch-poc:${COMMIT}-arm64" \
./ci/va-scratch-poc.sh
```

Build the unchanged production image from the same commit, with the same
builder, vendor context, arguments, and platform:

```sh
docker buildx build --load --platform linux/amd64 \
  --build-context vendor=./vendor \
  --build-arg SHA1VER="$(git rev-parse HEAD)" \
  --build-arg VERSION=scratch-poc \
  -f ci/va.dockerfile \
  -t "lamassu-va-distroless-poc:${COMMIT}" .
```

Record the image digest, size, architecture, and base image digest for both
images. Do not compare images built at different commits or with different
builder arguments.

## Runtime smoke test

Render a representative VA configuration using the existing Helm chart and
provide it to:

```sh
VA_CONFIG_FILE=/path/to/config.yml \
IMAGE="lamassu-va-scratch-poc:${COMMIT}" \
./ci/va-scratch-runtime-smoke.sh
```

The test runs read-only, as UID/GID 65532, with a writable `/tmp`. It fails
when the container exits with a non-zero status because of a missing
loader/binary, permission, or other startup error. It does not classify
application log warnings as failures, because some missing optional runtime
files (such as an AMQP CA file when TLS is not enabled) are intentionally
tolerated by VA. Run the same command with the distroless image. This script
only proves the basic non-root startup and configuration-loading path; it does
not retain successful logs or prove dependency connectivity, storage writes, or
TLS behavior. Perform those comparisons with the manual Docker run sequence
documented below:

* effective identity and startup logs;
* PostgreSQL and AMQP connectivity;
* writes to the configured VA storage volume;
* successful outbound HTTPS to the representative CA/KMS endpoints;
* successful HTTPS using a custom CA configured through `ca_cert_file`.

When the dependencies run on a user-defined Docker network, pass that network
and the credential environment through the smoke-test inputs. Keep the env
file outside the repository:

```sh
cat > /tmp/va-poc.env <<'EOF'
LAMASSU_POSTGRES_USERNAME=lamassu
LAMASSU_POSTGRES_PASSWORD=<local-password>
LAMASSU_AMQP_USERNAME=lamassu
LAMASSU_AMQP_PASSWORD=<local-password>
EOF

VA_CONFIG_FILE=/tmp/va-config-poc-services.yml \
DOCKER_NETWORK=lamassu-poc \
VA_ENV_FILE=/tmp/va-poc.env \
IMAGE="lamassu-va-scratch-poc:${COMMIT}" \
./ci/va-scratch-runtime-smoke.sh
```

Repeat with `IMAGE="lamassu-va-distroless-poc:${COMMIT}"`. The configuration must
refer to the dependency containers on that network (for example
`lamassu-postgres` and `lamassu-rabbitmq`); the smoke script does not infer or
rewrite service hostnames. `VA_ENV_FILE` is optional for configurations that
do not require credentials, but is required for the local PostgreSQL/RabbitMQ
setup described here.

The HTTPS endpoints must be local deterministic test services with a known
certificate, not public endpoints or production services. A passing startup
test alone is not evidence that TLS trust is equivalent.

The first runtime attempt exposed an important identity dependency: without
`/etc/passwd`, the scratch image produced a different default PostgreSQL user
(`user=`) from distroless (`user=nonroot`). The POC now includes minimal
`passwd` and `group` files so this implicit runtime input is tested explicitly.
Repeat the startup and database checks after rebuilding the image.

### Initial POC attempt (before dependency setup)

On 2026-12-22, the VA scratch image was rebuilt for `linux/amd64` with the
vendored dependencies and the same commit/build arguments as the distroless
comparison. The image build completed successfully and declared
`65532:65532`.

The scratch and distroless smoke tests both loaded the configuration, started
the VA process, and reported the same effective PostgreSQL default user:

```text
user=nonroot
```

Both runs then stopped during PostgreSQL initialization with an incomplete
connection configuration:

```text
hostname resolving error: lookup user=: no such host
```

This is a parity result, not a successful application smoke test. It shows
that adding the minimal identity files removed the runtime difference observed
in the first attempt, but PostgreSQL connectivity and the subsequent CA/KMS
TLS checks remain pending. The next run must use a valid PostgreSQL hostname,
database, and credentials, and must execute on a network where the configured
services are reachable.

## Trivy comparison

Use the same pinned Trivy container/version and the same vulnerability DB
snapshot for both images. First reproduce CI's OS-only scan:

```sh
trivy image \
  --scanners vuln \
  --vuln-type os \
  --severity MEDIUM,HIGH,CRITICAL \
  --format json \
  -o va-distroless-os.json \
  "lamassu-va-distroless-poc:${COMMIT}"

trivy image \
  --scanners vuln \
  --vuln-type os \
  --severity MEDIUM,HIGH,CRITICAL \
  --format json \
  -o va-scratch-os.json \
  "lamassu-va-scratch-poc:${COMMIT}"
```

Then run the separate application/library comparison with
`--vuln-type os,library` and store those results separately. Record the Trivy
version, database status, image digest, platform, severity filter, and scanner
flags alongside the JSON/SARIF output.

Scratch is expected to remove OS package findings because those packages are
not present. It may also prevent OS detection and package inventory. Neither
result proves that Go/library CVEs were fixed; library findings must be
compared independently.

## Current conclusion

The static, CGO-free services are technically plausible scratch candidates,
but no production migration is recommended until the VA POC proves system and
custom CA trust, non-root startup, storage permissions, and the required
timezone behavior. `dmsmanager`, `ca-to-kms-migration`, and
`lamassu-db-migration` require additional runtime checks. AuthZ remains
associated with task #929 unless that branch becomes the accepted baseline.

## Current observed POC results

The VA scratch image was rebuilt for `linux/amd64` with the vendored
dependencies and the same commit/build arguments as the distroless image.
Both images declared UID/GID `65532:65532` and reported the same PostgreSQL
default user, `nonroot`, after the minimal identity files were added to the
scratch image.

When the scratch container was placed on a Docker network with PostgreSQL, it
progressed past PostgreSQL configuration and then stopped during event-bus
initialization. The rendered Helm configuration had empty AMQP hostnames, so
the client attempted `localhost:5672`. The distroless image produced the same
event-bus failure. This is an external environment/configuration limitation,
not a scratch-specific runtime failure.

An intermediate run still used empty AMQP hostnames and therefore did not
complete application startup. The final comparison below provides PostgreSQL
and AMQP on the same Docker network, passes the corresponding credential
environment variables, and uses the same network options for both images.
CA/KMS endpoints must also be reachable before TLS behavior can be assessed.

With PostgreSQL and RabbitMQ running on the same Docker network, the scratch
image subsequently connected to AMQP, registered both VA event handlers, and
reported:

```text
HTTP server listening on 0.0.0.0:8085:8085
HTTP server ready to accept requests
```

The process was then interrupted manually with `Ctrl-C` and performed its
shutdown sequence. This validated non-root startup, configuration loading,
PostgreSQL initialization, AMQP connectivity, handler registration, and the
read-only-root/tmpfs runtime setup for scratch. It did not validate outbound
CA/KMS TLS because those configured endpoints were not exercised.

The completed local runtime comparison used this sequence:

1. Start PostgreSQL (`pki` database) and RabbitMQ on `lamassu-poc`.
2. Set `storage.hostname` to `lamassu-postgres`.
3. Set all AMQP hostnames to `lamassu-rabbitmq`.
4. Run both images with the same read-only root, UID/GID, tmpfs mounts,
   network, configuration, and credential environment.
5. Publish the containers on ports `18085` and `18086`.
6. Query both health endpoints:

```sh
curl -i http://localhost:18085/health
curl -i http://localhost:18086/health
```

Both images returned `HTTP/1.1 200 OK` with `"health":true`, remained running,
connected to AMQP, registered the VA handlers, and reported the HTTP server
ready on port 8085. The images used were built from the same commit and
reported the same build SHA in the health response. This is the completed
non-root/startup/configuration/ PostgreSQL/AMQP parity result.

The exact local commands and temporary credentials are recorded in the task
conversation; production credentials must never be copied into this
document. The `docker run` comparison must always use the same network and
environment options for both images.

This runtime result does not replace the remaining TLS test: the local
configuration uses HTTP for the CA/KMS clients. It also does not replace the
like-for-like Trivy OS and library scans.
