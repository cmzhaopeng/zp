# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Repository

`github.com/cmzhaopeng/zp` — the top level holds only scaffolding (`README.md`, `test.txt`). All real code lives in **`mfa-service/`**, a Go 1.22 enterprise MFA (multi-factor authentication) HTTP service implementing TOTP enrollment/verification.

## Commands

Run everything from `mfa-service/`:

```bash
go build -o mfa-service ./cmd/server   # build the server binary
go test ./...                          # full test suite
go test ./internal/crypto/             # one package
go test -run TestGenerateTOTP ./internal/crypto/   # single test
go vet ./...                           # vet
gofmt -l .                             # list unformatted files
```

There is no `go.sum` checked in yet and no Makefile — `go build`/`go test` will resolve and download modules on first run.

**Run locally with dependencies (Postgres + Redis):**
```bash
cd deploy/docker && docker compose up   # brings up service + postgres + redis, applies migrations
```

**Required environment variables** (see `internal/config/config.go`):
- `MASTER_KEY` — **must be exactly 32 bytes.** Config validation only checks `>= 32`, but `crypto.NewLocalKMS` (AES-256) rejects anything not exactly 32, so a 33+ char key passes config load then fails router construction. Doubles as the API bearer token (`APIKeyAuth`).
- `DB_DSN` — Postgres DSN (required; panics if missing).
- `REDIS_ADDR` (default `localhost:6379`), `REDIS_PASS`, `LISTEN_ADDR` (default `:8080`), `APP_NAME` (default `MFA-Service`), `VAULT_ADDR`, `VAULT_TOKEN`.

## Architecture

Layered, dependency-injected design wired in `internal/api/router.go:NewRouter` — that function is the composition root: it constructs the pgx pool, Redis client, KMS, all three repositories, the TOTP service, and handlers, then mounts routes. Start there to trace any request.

**Layers (outer → inner):**
```
cmd/server/main.go        — process lifecycle, graceful shutdown, zap logger
  └─ internal/api         — chi router, middleware, HTTP handlers (thin; JSON in/out only)
       └─ internal/domain — business logic: totp.Service, backup.Service
            └─ internal/repository — data access behind interfaces
            └─ internal/crypto     — KMS (AES-256-GCM) + raw TOTP HMAC math
```

**Key boundaries:**
- **Repositories are interfaces** (`internal/repository/interfaces.go`): `SecretRepository` + `AuditRepository` are Postgres-backed (pgx), `ReplayRepository` is Redis-backed. Domain services depend on the interfaces, not the concrete types — mock these in tests.
- **`crypto.KMS` is an interface** with one impl, `LocalKMS`. Secrets are AES-256-GCM encrypted at rest; the plaintext base32 TOTP secret only exists transiently during enroll/verify.
- **Two distinct TOTP layers:** `internal/crypto/totp.go` is the pure algorithm (`GenerateTOTP`/`VerifyTOTP`, HMAC-SHA256, configurable period/digits/window). `internal/domain/totp/service.go` is the stateful orchestration around it — encryption, persistence, replay protection, and audit logging.

**Request flow (verify):** handler pulls `X-User-ID` header → `totp.Service.Verify` → decrypt stored secret via KMS → check Redis replay key `{userID}:{code}:{timeStep}` → `crypto.VerifyTOTP` with ±window → on success mark replay key (TTL = 3 periods) → write audit event.

**Cross-cutting conventions:**
- **User identity travels in the `X-User-ID` header**, not a path/body param. Handlers, rate limiter, and services all read it. Missing header → 400 in handlers, but the rate limiter silently skips limiting when it's absent.
- **Auth:** `middleware.APIKeyAuth` expects `Authorization: Bearer <MASTER_KEY>`. Public routes (`/healthz`, `/readyz`) are outside the authed group; everything under `/v1/*` is inside it plus per-user Redis rate limiting (10 attempts / 5 min).
- **Audit logging is best-effort** — `auditRepo.Write` errors are intentionally ignored in the service layer so audit failures never block auth.
- **`internal/domain/backup/`** (recovery codes: 10 bcrypt-hashed codes) exists but is **not yet wired into the router** — no HTTP surface for it currently.

**Persistence:** schema in `migrations/001_init.sql` — `mfa_secrets` (unique per user_id), `backup_codes`, and `mfa_audit_log` (range-partitioned by `created_at`). Docker compose auto-applies migrations via Postgres `docker-entrypoint-initdb.d`.

**Deploy:** `deploy/docker/Dockerfile` is multi-stage → `scratch` (non-root `USER 1000`). `deploy/k8s/deployment.yaml` runs 3 replicas, pulls all secrets from a `mfa-secrets` Secret, with liveness/readiness probes on `/healthz` `/readyz`.
