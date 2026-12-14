# pgvalve

**A zero-dependency PostgreSQL v3 wire-protocol safety valve: blocks destructive queries and table-locking DDL, catches ORM N+1 storms across any language or AI coding agent, and gates CI — with zero application code changes.**

[English](./README.md) | [简体中文](./README.zh-CN.md)

[![Go](https://img.shields.io/badge/Go-1.25+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Dependencies](https://img.shields.io/badge/dependencies-0%20external-22c55e)](#architecture)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

---

## The Problem vs. `pgvalve`

```text
WITHOUT pgvalve:
  Prisma / SQLAlchemy / pgx / Claude Code / psql ──────────────────────────▶ Postgres
     ├─ ORM loop fires 80x SELECTs (N+1) ──▶ exhausts pool in production
     ├─ CREATE INDEX without CONCURRENTLY ─▶ SHARE lock freezes all writes
     └─ AI agent runs DELETE FROM users; ──▶ table wiped in 9ms

WITH pgvalve (swap DATABASE_URL to :5433 or run `pgvalve wrap -- <cmd>`):
  Any App / ORM / AI Agent ──▶ [ pgvalve :5433 ] ──(safe traffic only)──▶ Postgres :5432
                                  │
                                  ├── Blocks DROP / TRUNCATE / DELETE without WHERE (SQLSTATE 42501)
                                  ├── Blocks/warns SHARE & ACCESS EXCLUSIVE DDL locks (SQLSTATE 55P03)
                                  ├── Tracks per-session SET [LOCAL] lock_timeout & PG 11+ fast defaults
                                  ├── Detects N+1 storms on Simple (Q) & Extended (Parse/Bind/Execute)
                                  └── Streams live telemetry to embedded WebUI (:5434) + CI SARIF/JSON
```

## 3-Second Demo (No Postgres or Docker Required)

Run a real PostgreSQL v3 wire-protocol session over loopback TCP (authentic `SSLRequest`, `StartupMessage`, Simple `Q`, and pipelined Extended `Parse`/`Bind`/`Execute`/`Sync` packets):

```bash
git clone https://github.com/maile456/pgvalve.git && cd pgvalve
go run ./cmd/pgvalve demo
```

Or install globally as a single static binary:

```bash
go install github.com/maile456/pgvalve/cmd/pgvalve@latest
pgvalve demo
```

Example real output:

```text
pgvalve demo — real PostgreSQL v3 wire-protocol traffic over loopback TCP
  wire proxy: 127.0.0.1:5433  ->  simulated postgres 16: 127.0.0.1:5432  (mode: guard)

Step 2/5 — ORM N+1 query storm (8x Extended Protocol Bind/Execute with distinct order IDs):
  [ALLOW] E   2.16ms  SELECT id, sku, qty FROM order_items WHERE order_id = $1
  [WARN]  E   2.16ms  SELECT id, sku, qty FROM order_items WHERE order_id = $1  PV301

Step 3/5 — Migration DDL lock hazards vs safe PG11+ migration:
  [BLOCK] Q   0.52ms  CREATE INDEX idx_orders_created_at ON orders (created_at);  PV101/SHARE
    -> client received native PG error: SQLSTATE 55P03 — pgvalve [PV101] CREATE INDEX without CONCURRENTLY acquires SHARE lock (blocks all writes)
  [WARN]  Q   2.68ms  ALTER TABLE users ADD CONSTRAINT fk_users_org FOREIGN KEY (org_id) REFERENCES orgs(id);  PV103/SHARE ROW EXCLUSIVE, PV109/ACCESS EXCLUSIVE
  [ALLOW] Q   2.65ms  BEGIN;
  [ALLOW] Q   2.66ms  SET LOCAL lock_timeout = '2s';
  [ALLOW] Q   2.62ms  ALTER TABLE users ADD COLUMN tier text DEFAULT 'free';

Step 4/5 — Rogue AI agent destructive queries (stopped before reaching Postgres):
  [BLOCK] Q   0.00ms  DELETE FROM users;  PV003/ROW EXCLUSIVE
    -> client received native PG error: SQLSTATE 42501 — pgvalve [PV003] DELETE without a selective WHERE clause would wipe the entire table
  [BLOCK] Q   0.00ms  DROP TABLE billing_invoices;  PV001/ACCESS EXCLUSIVE
    -> client received native PG error: SQLSTATE 42501 — pgvalve [PV001] Destructive DROP statement blocked by pgvalve

Step 5/5 — Same live TCP connection recovers cleanly after wire blocks:
    -> verified: 0 of 3 blocked queries ever reached upstream Postgres (16 safe queries forwarded)
```

Want to inspect the live dashboard interactively? Pass `--ui`:

```bash
pgvalve demo --ui 127.0.0.1:5434
```

---

## Why `pgvalve`?

Existing PostgreSQL guardrails are split across single-language ORM gems and static `.sql` linters:

| Capability | `bullet` / `nplusone` | `strong_migrations` | `squawk` | **`pgvalve`** |
|---|:---:|:---:|:---:|:---:|
| Works with any language / ORM (`pgx`, Prisma, Drizzle, SQLAlchemy, Rails, `psql`) | No | Ruby only | Static `.sql` only | **Yes (wire layer)** |
| Blocks destructive queries (`DELETE` w/o `WHERE`, `DROP`, `TRUNCATE`) at runtime | No | Partial | No | **Yes (native PG error)** |
| Read-only firewall mode for AI coding agents (incl. data-modifying CTEs) | No | No | No | **Yes (`--mode readonly`)** |
| Detects PG lock hazards + tracks session `SET [LOCAL] lock_timeout` | No | Ruby only | Static only | **Yes (wire + `check`)** |
| Catches N+1 storms across Extended Query (`Parse`/`Bind`/`Execute`) | ORM-specific | No | No | **Yes (distinct-param aware)** |
| Single zero-dependency binary + embedded live WebUI + SARIF CI gate | No | No | CLI only | **Yes** |

---

## Usage

### 1. Live Transparent Proxy (Dev, Staging, or AI Agents)

```bash
# Guard mode (default) with embedded live WebUI
pgvalve proxy --listen 127.0.0.1:5433 --upstream 127.0.0.1:5432 --ui 127.0.0.1:5434

# Connect directly to cloud Postgres (Neon, Supabase, RDS) with upstream SSL upgrade
pgvalve proxy --upstream "$DATABASE_URL" --listen 127.0.0.1:5433

# Read-only sandbox for Claude Code / Cursor / MCP Postgres servers
pgvalve proxy --upstream "$DATABASE_URL" --mode readonly --listen 127.0.0.1:5433
```

Then point your app, ORM, or AI agent at `postgres://user:pass@127.0.0.1:5433/dbname?sslmode=disable`.  
Authentication (`trust`, `md5`, `cleartext`, `SCRAM-SHA-256`) passes straight through transparently — `pgvalve` never needs your DB password.

### 2. CI / Test-Suite Wrapper (`pgvalve wrap`)

Starts an ephemeral proxy on `127.0.0.1:0`, rewrites `DATABASE_URL`, `PGHOST`, and `PGPORT` for the child command, runs your tests or agent, and fails CI if policy or N+1 budgets break:

```bash
# Fail CI if any destructive query, unsafe DDL lock, or N+1 storm occurs during tests
pgvalve wrap --fail-on nplus1 --sarif pgvalve.sarif -- npm test
pgvalve wrap --mode strict --json report.json -- pytest
```

### 3. Offline SQL Migration Check (`pgvalve check`)

Runs the exact same PostgreSQL lexer, lock-mode engine, and `lock_timeout` tracker directly on `.sql` migration files without needing a database:

```bash
pgvalve check examples/dangerous_migration.sql
pgvalve check --mode strict --sarif migrations/*.sql
```

### 4. Policy Configuration (`pgvalve.yaml`)

Generate a starter policy file with `pgvalve init` (see [`examples/pgvalve.yaml`](./examples/pgvalve.yaml)):

```yaml
mode: guard                 # observe | guard | strict | readonly
n_plus_one_threshold: 5
n_plus_one_window_ms: 500
n_plus_one_distinct: 3
slow_query_ms: 200

allow_tables:
  - tmp_*
  - _prisma_migrations

rules:
  PV101: block              # CREATE INDEX without CONCURRENTLY
  PV109: block              # Require SET [LOCAL] lock_timeout before ALTER TABLE
```

---

## Built-in Rules (`pgvalve rules`)

| ID | Category | Guard | Strict | PG Lock Mode | What it catches |
|---|---|---|---|---|---|
| `PV001` | destructive | block | block | `ACCESS EXCLUSIVE` | `DROP TABLE / DATABASE / SCHEMA / OWNED / MATERIALIZED VIEW` |
| `PV002` | destructive | block | block | `ACCESS EXCLUSIVE` | `TRUNCATE TABLE` |
| `PV003` | destructive | block | block | `ROW EXCLUSIVE` | `DELETE` without `WHERE` or tautology (`WHERE 1=1`, `WHERE true`) |
| `PV004` | destructive | block | block | `ROW EXCLUSIVE` | `UPDATE` without `WHERE` or tautology |
| `PV005` | destructive | block | block | — | `ALTER SYSTEM`, `GRANT ALL`, `ALTER ROLE ... SUPERUSER`, `COPY ... PROGRAM` |
| `PV006` | destructive | off | off | — | Any write/DDL in `--mode readonly` (incl. data-modifying CTEs & `SELECT INTO`) |
| `PV101` | ddl-lock | block | block | `SHARE` | `CREATE [UNIQUE] INDEX` without `CONCURRENTLY` (blocks all writes) |
| `PV102` | ddl-lock | block | block | `ACCESS EXCLUSIVE` | `DROP INDEX` without `CONCURRENTLY` (blocks reads & writes) |
| `PV103` | ddl-lock | warn | block | `ACCESS EXCLUSIVE` / `SHARE ROW EXCLUSIVE` | `ADD CONSTRAINT CHECK / FOREIGN KEY` without `NOT VALID` |
| `PV104` | ddl-lock | warn | block | `ACCESS EXCLUSIVE` | `ALTER COLUMN ... TYPE` full table rewrite risk |
| `PV105` | ddl-lock | warn | block | `ACCESS EXCLUSIVE` | `ADD COLUMN ... DEFAULT <volatile()>` rewrite (PG 11+ constant defaults pass!) |
| `PV106` | ddl-lock | warn | block | `ACCESS EXCLUSIVE` | `ALTER COLUMN ... SET NOT NULL` full table scan |
| `PV107` | ddl-lock | warn | block | `ACCESS EXCLUSIVE` | `ADD UNIQUE / PRIMARY KEY` without `USING INDEX` |
| `PV108` | ddl-lock | block | block | `ACCESS EXCLUSIVE` | `VACUUM FULL`, `CLUSTER`, non-concurrent `REINDEX`, `LOCK TABLE` |
| `PV109` | ddl-lock | warn | block | `ACCESS EXCLUSIVE` | `ALTER TABLE` without active session/tx `SET [LOCAL] lock_timeout` |
| `PV201` | hygiene | warn | warn | — | Unbounded `SELECT *` without `WHERE` or `LIMIT` (ignores `pg_*` catalogs) |
| `PV202` | hygiene | warn | block | — | Multi-statement Simple Query containing writes/DDL |
| `PV301` | runtime | warn | warn | — | N+1 query storm (repeated `SELECT` shape with distinct parameters) |
| `PV302` | runtime | warn | warn | — | Redundant duplicate `SELECT` with identical parameters |
| `PV303` | runtime | warn | warn | — | Slow query exceeding `slow_query_ms` |

---

## Architecture

`pgvalve` uses **zero external dependencies** (pure Go 1.25 standard library):

- `internal/pgwire`: PostgreSQL v3 framing (`StartupMessage`, `SSLRequest`, `CancelRequest`, Simple `Q`, Extended `P`/`B`/`D`/`E`/`C`/`S`/`H`, native `ErrorResponse` + `ReadyForQuery` synthesis, plus an in-process PG v3 mock server for testing and `demo`).
- `internal/sqlparse`: Full PostgreSQL lexical scanner handling `--` comments, nested `/* /* */ */` comments, `'...'`, `E'...'`, `"..."`, dollar-quoted `$tag$...$tag$` bodies, CTE verb resolution, multi-statement splitting, and canonical SQL fingerprinting.
- `internal/proxy`: Concurrent TCP wire proxy with **batch-atomic Extended Query buffering** — when a pipelined `Parse`/`Bind`/`Execute`/`Sync` batch contains a blocked statement, zero bytes of that batch ever reach upstream Postgres, preventing protocol desync.
- `internal/rules`, `internal/nplus1`, `internal/policy`, `internal/report`, `internal/webui`: Modular rule engine, sliding-window N+1/duplicate detector with p50/p95 tracking, zero-dep YAML/JSON policy parser, ANSI/JSON/SARIF 2.1.0 reporters, and `go:embed` SSE dashboard.

---

## Honest Boundaries & Limitations (v0.1)

- **Client-to-proxy TLS**: `pgvalve` upgrades proxy-to-upstream connections via TLS (`--upstream-ssl` or `sslmode=require` in upstream URL), while local clients connect over plaintext loopback (`sslmode=disable`). Client-side TLS termination is planned for v0.2.
- **Dynamic SQL inside stored functions**: `pgvalve` inspects SQL sent on the wire; dynamic SQL built at runtime inside PL/pgSQL `EXECUTE '...'` strings is not statically executed by the proxy.
- **No catalog/table-size introspection yet**: Lock rules flag unsafe DDL patterns regardless of row count (e.g. a 10-row lookup table vs a 100M-row table). Use `allow_tables` in `pgvalve.yaml` to exempt scratch tables.
- **No query execution plan (`EXPLAIN`) yet**: `PV303` measures actual wire latency; automated `EXPLAIN` index recommendations are on the roadmap.

See [`ROADMAP.md`](./ROADMAP.md) for v0.2–v0.4 plans.

## License

[MIT](./LICENSE)
