# Lamassu IoT - Project Instructions

Lamassu IoT is an IoT-first PKI (Public Key Infrastructure) designed for industrial scenarios. This is a Go-based microservices architecture with modular crypto engines, storage backends, and event systems.

## Workflow for Any Behavior Change

Applies to features, bug fixes, refactors and migrations. Read-only questions and trivial edits (typos, comments, formatting) skip it; when in doubt, follow it.

When the skill listed for a step is available in your tool, invoke it instead of paraphrasing it from memory. If it is not available, do the step by hand as described.

| Step | What to do | Skill (when available) |
|---|---|---|
| Design | Clarify intent and explore options before writing code. | `superpowers:brainstorming` |
| Plan | Short plan of small, verifiable steps; get agreement on non-trivial ones. | `superpowers:writing-plans` |
| Implement | Failing test first, then the code. Minimal diff scoped to the request. | `superpowers:test-driven-development`, `andrej-karpathy-skills:karpathy-guidelines` |
| Execute a plan | Run the plan step by step. | `superpowers:executing-plans`, or `superpowers:subagent-driven-development` when tasks are independent |
| Parallel work | Split independent areas across parallel agents, each in its own git worktree. | `superpowers:dispatching-parallel-agents`, `superpowers:using-git-worktrees` |
| Debug | Find the root cause before changing code. | `superpowers:systematic-debugging` |
| Verify | Run the relevant build and tests (see [Running Tests](#running-tests)) and the [Contract Consistency](#contract-consistency-always-verify) checks. Report the real output; do not claim "done" without it. | `superpowers:verification-before-completion` |
| Review | Review the diff before handing it over. | `superpowers:requesting-code-review`, `code-review`; `simplify` for cleanups |
| Receive feedback | Verify review feedback technically before applying it. | `superpowers:receiving-code-review` |
| Close | Leave the branch ready; the user decides on commit, merge or PR. | `superpowers:finishing-a-development-branch` |

For changes covered by a specification or RFC in `docs/internal-specs/`, read the relevant document before implementation and respect its design decisions. If the change alters those decisions or makes the document inaccurate, update the specification in the same change.

### Security-sensitive work

Applies to any security request, and to changes touching KMS, key bindings, crypto engines, EST, authentication or authorization. Run it after the design step and again on the finished diff, in addition to the workflow above:

1. Threat model of the change (STRIDE/DREAD): `anthropic-skills:stride-dread-threat-model`.
2. Security review of the diff: `security-review`.
3. Broader hardening scan (OWASP, CWE, CVEs, secrets, injection): `code-modernization:modernize-harden`. Only for audits or when asked to harden, not for every small change.

Do not run it for unrelated changes.

### Documentation

Documentation tasks follow the `pki-documentation-suite` agents, when available: `pki-source-code-specialist` first, then `pki-documentation-author`, the PKI and crypto reviewers, and `final-quality-gate`. Load `lamassu-style-guide` and `lamassu-glossary` for any doc edit.

### Commits and pull requests

CI (`.github/workflows/conventional-commits.yaml`) checks every non-merge commit subject in a pull request, and the pull request title, against the Conventional Commits format that `cliff.toml` uses to build `CHANGELOG.md`:

```
<type>[(<scope>)][!]: <subject>
```

- `type` must be one of `feat`, `fix`, `bump`, `revert`, `remove`, `security`, `test`, `chore`, `refactor`, `docs`, `build` or `ci`. Any other type fails the check; for example, use `chore` for formatting instead of `style`.
- The scope is optional. It must start with an alphanumeric character; subsequent characters may also include `.`, `_`, `,` and `-`.
- Mark a breaking change with `!` after the type or scope, and describe it in a `BREAKING CHANGE:` footer. The changelog template does not include that footer, so include a meaningful summary in the subject.
- Sign off every commit (`git commit -s`): the DCO check requires a `Signed-off-by` line.
- Do not add author, tool, or AI attribution to pull request titles or descriptions.

## Project Architecture

### Core Services
- **CA Service** (`backend/cmd/ca/`): Certificate Authority management and certificate issuance
- **KMS Service** (`backend/cmd/kms/`): Key Management Service for cryptographic operations
- **Device Manager** (`backend/cmd/device-manager/`): IoT device lifecycle management  
- **DMS Manager** (`backend/cmd/dms-manager/`): Device Management System operations (enrollment, re-enrollment)
- **VA Service** (`backend/cmd/va/`): Validation Authority for OCSP/CRL
- **Alerts Service** (`backend/cmd/alerts/`): Event notifications and subscriptions

### Repository Structure
| Path | Purpose |
|------|---------|
| `backend/` | Core service implementations (cmd + pkg) |
| `core/` | Shared domain models, service interfaces, helpers |
| `engines/` | Pluggable adapters (crypto, storage, eventbus, filesystem) |
| `sdk/` | HTTP clients implementing service interfaces |
| `monolithic/` | All-in-one development mode |
| `connectors/` | Cloud integrations (AWS IoT) |
| `shared/` | Common libraries (HTTP, AWS helpers) |
| `ee/` | Lamassu Enterprise features (Oracle storage and Authz database), under `ee/LICENSE`; linked only with `-tags enterprise` |

### Key Patterns

**Go Module**: Single module (`github.com/lamassuiot/lamassuiot/v4`) with one root `go.mod`. Use `go mod tidy` and `go mod vendor`.

**Service Assembly Pattern**: Each service follows the assembler pattern in `backend/pkg/assemblers/`. Services are composed of:
- Storage repos (Postgres via `engines/storage/postgres`)
- Crypto engines (Software, PKCS11, AWS KMS, AWS Secrets, Azure Key Vault, Azure Secrets, Vault)
- Event buses (AMQP/RabbitMQ, AWS EventBridge, in-memory)
- HTTP routers with middleware chains
- Background jobs (e.g., certificate monitoring)

Example assembler flow:
```go
// 1. Setup loggers with helpers.SetupLogger
// 2. Create storage instances
// 3. Build service with NewXService(builder)
// 4. Wrap with middleware (event publishing, audit)
// 5. Setup HTTP routes
// 6. Start background jobs if enabled
```

**Engine Abstraction**: Core interfaces in `core/pkg/engines/` define contracts:
- `storage.*Repo` - Database operations (CACertificatesRepo, CertificatesRepo, etc.)
- `cryptoengines.CryptoEngine` - Key operations, signing, verification
- `eventbus.EventBus` - Pub/sub messaging with CloudEvents

**Configuration**: Uses mapstructure in `backend/pkg/config/` and `core/pkg/config/`. Each service embeds core configs for storage, event bus, crypto engines.

**Enterprise code (`ee/`)**: The Lamassu Enterprise features live in `ee/` (see `ee/README.md`). Code outside `ee/` imports it only from files with `//go:build enterprise`, and those import only `ee/register`, which registers every enterprise feature. `TestOSSBuildDoesNotDependOnEnterpriseCode` (`core/pkg/edition`) enforces this. Without the tag, selecting an enterprise provider fails with `edition.ErrEnterpriseOnly`.

## Contract Consistency (always verify)

The same data model is described in three places. Whenever you change one, check the other two in the same change:

1. **Go model**: structs in `core/pkg/models/` (`json` and `gorm` tags) plus the Postgres migrations in `engines/storage/postgres/migrations/`.
2. **OpenAPI**: `docs/specs/*-openapi.yaml`. This is the single copy of each spec: embedded by `docs/specs/embed.go`, no symlinks or duplicates elsewhere. A new spec must also be added to `TestEveryOpenAPISpecHasAnAssignedSuite` in `backend/pkg/routes/spec_inventory_test.go`.
3. **Authz schema**: `connectors/authz/pki.json`, one entry per entity.

What must agree:
- Fields: every API field exists in the OpenAPI schema and the model, and nothing removed from the model stays in the spec. This includes nested and embedded structs.
- `pki.json` uses **database column names**, not API names (for example `last_seen` in the DB and `seen_at` in the API). Take names from the model's gorm column or the migration, and flatten embedded structs with their `embeddedPrefix`.
- `filterable` lists the columns of the table, or of its `view_tables` entry when the entity has one (`certificates_view` exposes `c.*`). Drop columns that a migration drops and add columns it creates.
- `relations` mirror the foreign keys of the migrations, including cross-schema ones. Self-references (such as `device_groups.parent_id`) are left out: the policy builder offers every relation, and the authz engine rejects a relation back to the same entity. `primary_key` matches the table's primary key.
- Column types in `filterable` match the database type.

Verify before reporting done:
```bash
go test ./backend/pkg/routes/ ./backend/pkg/services/ -run OpenAPI   # OpenAPI contract tests
cd connectors/authz && go test ./...                                 # loads pki.json
```

## Development Workflows

### Quick Start - Monolithic Mode
```bash
# Run all services in one process (Docker required for deps)
go run ./monolithic/cmd/development/main.go

# With specific crypto engines
go run ./monolithic/cmd/development/main.go -cryptoengines="vault,pkcs11"

# With AWS IoT connector
go run ./monolithic/cmd/development/main.go -awsiot -awsiot-keyid=XXX -awsiot-keysecret=YYY

# Use in-memory eventbus (no RabbitMQ needed)
go run ./monolithic/cmd/development/main.go -inmemory-eventbus

# Persist on Oracle instead of PostgreSQL (Lamassu Enterprise: requires
# -tags enterprise; wfx falls back to in-memory SQLite)
go run -tags enterprise ./monolithic/cmd/development/main.go -storage=oracle

# Available flags: -standard-docker-ports, -disable-monitor, -disable-eventbus, 
#                  -disable-ui, -use-aws-eventbus
```
Access at `http://localhost:8080` or `https://localhost:8443`

### Running Tests
```bash
# Run tests for specific module (workspace-aware)
cd backend && go test ./... -timeout 900s

# With coverage
go tool gotestsum --format github-actions ./... -coverpkg=./... -coverprofile coverage.txt

# Migration tests (require Docker)
cd engines/storage/postgres && go test ./migrations_test/...

# Oracle tests (Lamassu Enterprise: require -tags enterprise and Docker)
LAMASSU_TEST_STORAGE_PROVIDER=oracle go test -tags enterprise ./connectors/authz/... ./backend/pkg/assemblers/tests/...
```

### Building Services
```bash
# Build specific service
go build -o ca backend/cmd/ca/main.go

# With version info (production pattern)
VERSION=v3.0.0 SHA1VER=$(git rev-parse HEAD) now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
go build -ldflags "-X main.version=$VERSION -X main.sha1ver=$SHA1VER -X main.buildTime=$now" -o ca backend/cmd/ca/main.go
```

## Code Conventions

### Layer Architecture (Top to Bottom)
1. **Routes** (`backend/pkg/routes/`) - Gin router groups and URL path definitions
   ```go
   rv1.POST("/cas", routes.CreateCA)
   ```
2. **Controllers** (`backend/pkg/controllers/`) - HTTP handlers, request/response serialization
   ```go
   func (r *caHttpRoutes) CreateCA(ctx *gin.Context) {
       var body resources.CreateCABody
       ctx.BindJSON(&body)
       result, err := r.svc.CreateCA(ctx, services.CreateCAInput{...})
       ctx.JSON(201, result)
   }
   ```
3. **Services** (`backend/pkg/services/`, interfaces in `core/pkg/services/`) - Business logic
   ```go
   type CAService interface {
       CreateCA(ctx context.Context, input CreateCAInput) (*models.CACertificate, error)
   }
   ```
4. **Storage** (`core/pkg/engines/storage/`, impl in `engines/storage/postgres/`) - Database operations
   ```go
   type CACertificatesRepo interface {
       Insert(ctx context.Context, ca *models.CACertificate) (*models.CACertificate, error)
   }
   ```

### Service Implementation Pattern
- Core domain models in `core/pkg/models/` (CACertificate, Device, Certificate)
- Service interfaces in `core/pkg/services/` define the contract
- Implementations in `backend/pkg/services/` use storage repos
- Input/output structs for complex parameters (e.g., `CreateCAInput`)
- Always use `context.Context` as first parameter
- Services have a `SetService()` method for middleware wrapping

### Middleware Pattern
Services wrapped via middleware pattern for cross-cutting concerns:
```go
// In assembler
svc = eventpub.NewCAEventBusPublisher(eventPublisher)(svc)
svc = auditpub.NewCAAuditEventBusPublisher(auditPublisher)(svc)

// Middleware implementation (backend/pkg/middlewares/)
type CAEventPublisher struct {
    Next       services.CAService
    eventMWPub ICloudEventPublisher
}
func (mw CAEventPublisher) CreateCA(ctx context.Context, input ...) (*models.CACertificate, error) {
    defer func() {
        if err == nil { mw.eventMWPub.PublishCloudEvent(ctx, output) }
    }()
    return mw.Next.CreateCA(ctx, input)
}
```

## Event-Driven Architecture

### Event Publishing
Events are published automatically via middleware after successful operations. Event types defined in `core/pkg/models/events.go`.

**Event Sources**: Service identifiers prevent infinite loops
- `service/ca` - CA operations
- `service/kms` - Key management
- `service/devmanager` - Device operations
- `service/ra` - DMS operations
- `service/alerts` - Alert subscriptions

**Event Types**: Follow `{resource}.{action}` pattern
- CA: `ca.create`, `ca.status.update`, `ca.sign.certificate`
- Certificate: `certificate.create`, `certificate.status.update`
- Device: `device.create`, `device.update`, `device.delete`

**CloudEvents Format**: All events use CloudEvents specification with type, source, subject, and data fields.

### Event Subscription Pattern
Event handlers in service assemblers use dispatch pattern:
```go
// Event handler setup (backend/pkg/handlers/)
eventHandlers := handlers.NewServiceEventHandler(logger, service)
subHandler := ceventbus.NewEventBusMessageHandler(
    "SERVICE-DEFAULT",
    []string{"ca.#", "certificate.#"},  // Wildcard routing keys
    subscriber,
    logger,
    *eventHandlers,
)
subHandler.RunAsync()

// Handler dispatch
DispatchMap: map[string]func(*event.Event) error{
    string(models.EventCreateCAKey): func(e *event.Event) error {
        ca, err := chelpers.GetEventBody[models.CACertificate](event)
        return service.ProcessCA(context.Background(), ca)
    },
}
```

## Database Patterns

### Migration Testing
Migration tests in `engines/storage/postgres/migrations_test/` validate schema changes:
- **Test Naming**: `MigrationTest_{DBNAME}_{TIMESTAMP}_{description}` (exact pattern required)
- **Database Setup**: Use `RunDB(t, logger, dbName)` helper for Docker Postgres
- **Apply Migrations**: Use `ApplyMigration(t, logger, con, dbName)` - auto-detects migration from test name
- **Test Data**: Focus assertions on test-created data using IDs to avoid cross-test contamination
- **Cleanup**: Defer cleanup from RunDB to ensure containers are removed

Example:
```go
func MigrationTest_CA_20250107164937_add_is_ca(t *testing.T, logger *logrus.Entry, con *gorm.DB) {
    ApplyMigration(t, logger, con, CADBName)
    
    // Insert test data with known ID
    con.Exec(`INSERT INTO ca_certificates (id, ...) VALUES('test-ca-id', ...)`)
    
    // Assert on specific test data only
    var result map[string]any
    tx := con.Raw("SELECT * FROM ca_certificates WHERE id = 'test-ca-id'").Scan(&result)
    assert.Equal(t, "test-ca-id", result["id"])
}
```

### Storage Repository Implementation
Repositories in `engines/storage/postgres/` implement interfaces from `core/pkg/engines/storage/`:
- Use GORM for ORM operations
- Paginated queries return JSON strings via `StorageListRequest[T]`
- Select methods return existence boolean + optional entity
- Always return full models, not partial updates

## HTTP Endpoint Implementation

### Implementation Steps
1. **Define Routes** (`backend/pkg/routes/{service}.go`)
   ```go
   rv1.POST("/cas", routes.CreateCA)
   rv1.GET("/cas/:id", routes.GetCAByID)
   ```

2. **Create Controller** (`backend/pkg/controllers/{service}.go`)
   ```go
   type caHttpRoutes struct { svc services.CAService }
   func (r *caHttpRoutes) CreateCA(ctx *gin.Context) {
       var body resources.CreateCABody
       if err := ctx.BindJSON(&body); err != nil { ... }
       result, err := r.svc.CreateCA(ctx, services.CreateCAInput{...})
       // Map errors to HTTP status codes
       ctx.JSON(201, result)
   }
   ```

3. **Define Service Interface** (`core/pkg/services/{service}.go`)
   ```go
   type CAService interface {
       CreateCA(ctx context.Context, input CreateCAInput) (*models.CACertificate, error)
   }
   ```

4. **Implement Business Logic** (`backend/pkg/services/{service}.go`)
   ```go
   func (svc *CAServiceBackend) CreateCA(ctx context.Context, input CreateCAInput) (*models.CACertificate, error) {
       // Validate input
       // Call storage repos
       // Return domain models
   }
   ```

5. **Wire in Assembler** (`backend/pkg/assemblers/{service}.go`)
   ```go
   httpEngine := routes.NewGinEngine(logger)
   httpGrp := httpEngine.Group("/")
   routes.NewCAHTTPLayer(httpGrp, svc)
   ```

## Testing Strategies

### Integration Tests
- Use `dockertest` for container lifecycle (Postgres, Vault, RabbitMQ)
- Test helpers in `engines/*/test/` packages
- Clean up resources in defer statements

### Service Tests
- Mock storage repos and external services
- Test middleware behavior separately
- Use `testify/assert` for assertions

## Debugging Tips

### Logs
Each component uses structured logging with `helpers.SetupLogger(level, service, component)`:
```go
lSvc := helpers.SetupLogger(conf.Logs.Level, "CA", "Service")
lStorage := helpers.SetupLogger(conf.Storage.LogLevel, "CA", "Storage")
```

### Monolithic Mode
Use `monolithic/cmd/development/main.go` for local development:
- Runs all services in single process
- Automatically starts Docker dependencies (Postgres, RabbitMQ, Vault, SoftHSM proxy)
- In-memory event bus option (`-inmemory-eventbus`) for faster iteration
- Hot-reloadable with `go run`

### Common Issues
- **Workspace errors**: Run `go mod tidy`
- **Migration test failures**: Ensure test function name matches pattern `MigrationTest_{DB}_{TIMESTAMP}_{desc}`
- **Event not firing**: Check middleware is applied in assembler and event bus is enabled
- **Test data conflicts**: Use unique IDs in migration tests, don't rely on clean DB state

## Container Deployment

### Dockerfile Pattern
Each service has a Dockerfile in `ci/` with multi-stage build:
```dockerfile
# Build stage: golang:1.27.3-bookworm
FROM scratch AS vendor  # replaced in CI via --build-context vendor=./vendor
COPY go.mod go.sum ./
COPY --from=vendor / vendor/
RUN <use vendor/ if it has modules.txt, else go mod download>
COPY {all source dirs, including ee} ...
ARG BUILD_TAGS=  # "enterprise" for the -ee images
RUN --mount=type=cache,target=/root/.cache/go-build go build -tags "<service tags> ${BUILD_TAGS}" -ldflags="-X main.version=..."

# Runtime stage: distroless non-root image
CMD ["/app/service"]
```

### Service-Specific Notes
- **CA, VA, Device Manager, DMS Manager and Alerts**: Build static binaries with
  `CGO_ENABLED=0` and `-tags nopkcs11`, and use
  `gcr.io/distroless/static-debian13:nonroot` at runtime.
- **KMS Service**: Requires CGO and PKCS#11 support. Its runtime is
  `gcr.io/distroless/cc-debian13:nonroot`; the PKCS#11 client libraries are
  copied from an Ubuntu-based build stage.
- **KMS PKCS#11 proxy**: Uses Ubuntu for the proxy stage because its p11-kit
  libraries must match the SoftHSM image. This does not make Ubuntu the
  general runtime image for the CA.
- **AWS Connector**: Includes ca-certificates for TLS
- **Authz**: Uses `ubuntu:26.04` as its runtime image.
- **Monolithic**: Single container for dev/testing
- **Enterprise images**: CA, KMS, VA, Device Manager, DMS Manager, Alerts,
  Authz and ca-to-kms-migration also publish a `lamassu-<service>-ee` image,
  built with `BUILD_TAGS=enterprise`. AWS Connector, upgrade-check and
  lamassu-db-migration have no enterprise variant.

## Anti-Patterns

- ❌ Don't add nested `go.mod` files - the repo is a single module
- ❌ Don't hardcode crypto engine IDs - use configuration
- ❌ Don't test database state globally - focus on test-created data
- ❌ Don't use raw SQL without parameterization
- ❌ Don't import across modules outside workspace dependencies
- ❌ Don't make assumptions about event delivery order
- ❌ Don't return partial models from storage repos
- ❌ Don't import `ee/` from outside `ee/` except in files with `//go:build enterprise`
