-- Example migration with classic PostgreSQL production outage hazards.
-- Inspect offline with: pgvalve check examples/dangerous_migration.sql

-- 1. SHARE lock blocks all INSERT/UPDATE/DELETE writes during index build (PV101)
CREATE INDEX idx_orders_user_id ON orders (user_id);

-- 2. Full table scan under SHARE ROW EXCLUSIVE without NOT VALID (PV103) + no lock_timeout (PV109)
ALTER TABLE orders ADD CONSTRAINT fk_orders_user FOREIGN KEY (user_id) REFERENCES users (id);

-- 3. Volatile DEFAULT forces full table rewrite under ACCESS EXCLUSIVE even on Postgres 11+ (PV105)
ALTER TABLE users ADD COLUMN trace_id uuid DEFAULT gen_random_uuid();

-- 4. Safe PG 11+ fast-default migration inside a transaction with lock_timeout (0 findings!)
BEGIN;
SET LOCAL lock_timeout = '2s';
ALTER TABLE users ADD COLUMN plan_tier text DEFAULT 'free';
COMMIT;
