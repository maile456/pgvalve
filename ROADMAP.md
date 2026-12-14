# Roadmap

`pgvalve` v0.1 delivers the complete PostgreSQL v3 wire-protocol vertical slice: zero-dependency Go binary, Simple + Extended Query (`Parse`/`Bind`/`Execute`/`Sync`) interception, destructive DML/DDL blocking with native PostgreSQL `ErrorResponse`, accurate PostgreSQL 11–17 lock-mode analysis with per-session `lock_timeout` tracking, sliding-window N+1 / duplicate burst detection, `pgvalve wrap` CI gating with JSON/SARIF output, offline `pgvalve check`, and an embedded live WebUI.

Below is the prioritized roadmap beyond v0.1.

## v0.2 — Deeper Protocol & Human-in-the-Loop Controls
- **Client-side TLS termination (`--listen-tls`)**: Accept `SSLRequest` (`S`) with a self-signed or user-supplied TLS certificate so clients enforcing `sslmode=require` locally do not need `sslmode=disable`.
- **Interactive approval gate (`--approve`)**: Hold high-risk writes or DDL in-flight on the wire and allow one-click approve/reject from the CLI or WebUI (built for supervised AI coding agents).
- **Idle-in-transaction detector (`PV304`)**: Alert when a connection stays in `T` (in-transaction) state without activity beyond a configurable threshold.
- **Row-cap & payload guard (`PV305`)**: Warn or truncate/abort when a single query streams more than `max_rows` `DataRow` frames.

## v0.3 — Schema-Aware & Execution-Plan Intelligence
- **Optional read-only `EXPLAIN` side-channel**: For slow or unbounded queries in dev/CI, run `EXPLAIN (FORMAT JSON)` on a separate read-only connection to flag sequential scans on large tables and suggest missing composite indexes.
- **PG catalog-aware lock validation**: Query `pg_constraint` / `pg_class` in dev/staging to distinguish `SET NOT NULL` backed by an already-validated `CHECK (col IS NOT NULL)` constraint (zero scan) from unvalidated scans, and skip lock rules on tiny tables below a configurable row threshold.
- **Baseline diffing in CI**: Compare `pgvalve wrap --json` output against a committed baseline so CI only fails on *newly introduced* N+1 storms or lock regressions.

## v0.4 — Production Sidecar & Ecosystem Integrations
- **Prometheus `/metrics` & OpenTelemetry (OTLP) span export**: Export per-fingerprint latency histograms, N+1 counters, and firewall block metrics directly to existing observability stacks.
- **Kubernetes sidecar & Helm chart**: Drop-in `127.0.0.1:5433` sidecar container with hot-reloaded `pgvalve.yaml` ConfigMap.
- **GitHub Action**: First-class `pgvalve-action` posting PR annotations for migration lock hazards and test-suite N+1 regressions.
- **Multi-database wire engines**: Pluggable protocol frontends for MySQL 8 wire protocol and PgBouncer transaction-pooling mode.
