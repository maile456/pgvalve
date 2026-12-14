# pgvalve

**零依赖 PostgreSQL v3 线协议安全阀：在网络协议层拦截破坏性 SQL 与锁表 DDL、跨语言捕获 ORM N+1 查询风暴并作为 CI 门禁——无需修改一行应用代码。**

[English](./README.md) | [简体中文](./README.zh-CN.md)

---

## 为什么需要 `pgvalve`？

```text
没有 pgvalve：
  Prisma / SQLAlchemy / pgx / Claude Code / psql ──────────────────────────▶ Postgres
     ├─ ORM 循环发出 80 次 SELECT（N+1）──▶ 线上连接池耗尽
     ├─ CREATE INDEX 漏写 CONCURRENTLY ──▶ SHARE 锁阻塞全表写入
     └─ AI Agent 误发 DELETE FROM users; ──▶ 9 毫秒清空整表

接入 pgvalve（只需把 DATABASE_URL 指向 :5433，或运行 `pgvalve wrap -- <命令>`）：
  任意应用 / ORM / AI Agent ──▶ [ pgvalve :5433 ] ──(仅放行安全流量)──▶ Postgres :5432
                                    │
                                    ├── 协议层拦截 DROP / TRUNCATE / 无 WHERE 删除更新（原生 SQLSTATE 42501）
                                    ├── 拦截/告警 SHARE 与 ACCESS EXCLUSIVE 锁表 DDL（SQLSTATE 55P03）
                                    ├── 追踪会话级 SET [LOCAL] lock_timeout，精准区分 PG 11+ 常量/易变 DEFAULT
                                    ├── 同时解析 Simple (Q) 与 Extended (Parse/Bind/Execute) 协议捕获 N+1 风暴
                                    └── 内置零依赖实时 WebUI（:5434）+ CI JSON / SARIF 2.1.0 报告
```

## 3 秒开箱体验（无需安装 Postgres 或 Docker）

内置真实的 PostgreSQL v3 线协议模拟后端与客户端，在本地回环 TCP 上跑通完整协议拦截与 N+1 捕获：

```bash
git clone https://github.com/maile456/pgvalve.git && cd pgvalve
go run ./cmd/pgvalve demo
```

或直接安装单文件二进制：

```bash
go install github.com/maile456/pgvalve/cmd/pgvalve@latest
pgvalve demo
```

附带实时 WebUI 控制台查看每一条线协议拦截记录与 N+1 簇：

```bash
pgvalve demo --ui 127.0.0.1:5434
```

---

## 核心用法

### 1. 透明代理模式（本地开发 / 预发 / AI Coding Agent 防护）

```bash
# 默认 guard 模式 + 实时 WebUI 控制台
pgvalve proxy --listen 127.0.0.1:5433 --upstream 127.0.0.1:5432 --ui 127.0.0.1:5434

# 直连云端 Postgres（Neon / Supabase / RDS，自动识别 sslmode=require 升级上游 TLS）
pgvalve proxy --upstream "$DATABASE_URL" --listen 127.0.0.1:5433

# AI Agent 只读沙箱（拦截一切写操作、DDL 及带修改的 CTE）
pgvalve proxy --upstream "$DATABASE_URL" --mode readonly --listen 127.0.0.1:5433
```

客户端只需连接 `127.0.0.1:5433`（`sslmode=disable`），所有鉴权（`trust`、`md5`、`SCRAM-SHA-256`）原样透传，`pgvalve` 不需要接触数据库密码。

### 2. CI / 测试套件门禁（`pgvalve wrap`）

自动在临时端口启动代理并重写子进程的 `DATABASE_URL`、`PGHOST`、`PGPORT`，运行结束后输出完整审计报告与 SARIF/JSON：

```bash
pgvalve wrap --fail-on nplus1 --sarif pgvalve.sarif -- npm test
pgvalve wrap --mode strict --json report.json -- pytest
```

### 3. 离线 SQL 迁移检查（`pgvalve check`）

复用同一套 PostgreSQL 词法分析器与锁模式引擎，无需连接数据库即可在 CI 中检查迁移脚本：

```bash
pgvalve check examples/dangerous_migration.sql
pgvalve check --mode strict --sarif migrations/*.sql
```

### 4. 查看全部内置规则与初始化配置

```bash
pgvalve rules
pgvalve init --out pgvalve.yaml
```

---

## 内置规则速览

- **破坏性操作防护（`PV001`–`PV006`）**：`DROP TABLE/DATABASE/SCHEMA`、`TRUNCATE`、无 `WHERE` 或永真 `WHERE 1=1`/`WHERE true` 的 `DELETE`/`UPDATE`、`ALTER SYSTEM`、`GRANT ALL`、`COPY ... PROGRAM`（RCE 风险），以及 `--mode readonly` 下对一切写操作（含 `WITH (... DELETE) SELECT` 与 `SELECT INTO`）的强制阻断。
- **零停机 DDL 锁风险防护（`PV101`–`PV109`）**：精准区分 `CREATE INDEX`（`SHARE` 锁阻塞写）与 `DROP INDEX`（`ACCESS EXCLUSIVE` 锁阻塞读写）、无 `NOT VALID` 的 `CHECK`/`FOREIGN KEY`、`ALTER COLUMN TYPE` 重写、PG 11+ 易变 `DEFAULT`（如 `gen_random_uuid()`/`random()`）重写、`SET NOT NULL` 全表扫描、无 `USING INDEX` 的 `UNIQUE`/`PRIMARY KEY`、`VACUUM FULL`/`CLUSTER`/`REINDEX`/`LOCK TABLE`，以及按会话/事务追踪是否先设置了 `SET [LOCAL] lock_timeout`。
- **查询卫生与运行时分析（`PV201`–`PV303`）**：无 `WHERE`/`LIMIT` 的 `SELECT *`、含写操作的多语句拼接、基于滑动窗口与绑定参数多样性的 N+1 风暴检测（`PV301`）、同参数重复查询检测（`PV302`）与慢查询告警（`PV303`）。

---

## 诚实边界与路线图（v0.1）

- **客户端侧 TLS**：v0.1 支持代理到云端上游的 TLS 升级，本地客户端与代理之间使用回环明文连接；客户端侧 TLS 终结列入 v0.2。
- **存储过程内动态 SQL**：拦截作用于线协议传输的 SQL，不解析 PL/pgSQL `EXECUTE '...'` 内部运行时拼接的动态语句。
- **表行数感知与自动 `EXPLAIN`**：v0.1 基于语法与会话状态做低开销线速判断，不额外查询 `pg_class` 行数或执行 `EXPLAIN`；临时表可通过 `pgvalve.yaml` 的 `allow_tables` 放行。

完整演进规划请见 [`ROADMAP.md`](./ROADMAP.md)。

## 开源协议

[MIT](./LICENSE)
