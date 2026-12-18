# Lamassu Enterprise

This directory holds the Lamassu Enterprise features. It is licensed under
[`LICENSE`](LICENSE), not the Mozilla Public License 2.0 that covers the rest of
the repository, and it does not accept external contributions (see
[CONTRIBUTING.md](../CONTRIBUTING.md#lamassu-enterprise-code-ee)).

## Features

| Feature | Code | Documentation |
|---|---|---|
| Oracle storage engine | [`engines/storage/oracle/`](engines/storage/oracle/) | [Operations](docs/oracle-storage-engine.md), [design](docs/oracle-storage-engine-design.md) |
| Oracle database for Authz | [`connectors/authz/oracle/`](connectors/authz/oracle/) | [Operations](docs/oracle-storage-engine.md) |

## Building

The services link this code only when they are built with the `enterprise`
build tag. Without it they still accept the provider names but fail with an
error that names the enterprise build.

```sh
go build -tags enterprise ./...

# Monolithic development mode on Oracle
go run -tags enterprise ./monolithic/cmd/development/main.go -storage=oracle

# Oracle integration tests
LAMASSU_TEST_STORAGE_PROVIDER=oracle go test -tags enterprise ./connectors/authz/... ./backend/pkg/assemblers/tests/...
```

The packages under `ee/` have no build tag themselves, so `go build ./...` and
`go test ./ee/...` compile and test them without `-tags enterprise`.

## How it is wired in

[`register/`](register/) is the single package that enables the enterprise
features. Outside `ee/`, only files built with `//go:build enterprise` import
it:

- `backend/pkg/storage/builder/registrar_enterprise.go`, for every backend
  service and the monolithic launcher;
- `connectors/authz/pkg/api/ee.go`, for Authz.

`TestOSSBuildDoesNotDependOnEnterpriseCode` (`core/pkg/edition`) fails if any
other code outside `ee/` imports `ee/`. A new enterprise feature registers
itself from `register/`.

## Images

The release workflows publish an enterprise variant, built with
`BUILD_TAGS=enterprise`, of every image that uses the storage builder or Authz:
`ghcr.io/lamassuiot/lamassu-<service>-ee` for `ca`, `kms`, `devmanager`,
`dmsmanager`, `va`, `alerts`, `authz` and `ca-to-kms-migration`.
