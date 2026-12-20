# SQL (queries, schemas, migrations)

## Toolchain
| Purpose | Tools |
|---|---|
| Lint / format | `sqlfluff lint --dialect <postgres|mysql|tsql|bigquery|snowflake|...>`, `sqlfluff fix` |
| Migrations safety | `squawk` (PostgreSQL), `strong_migrations` (Rails), `gh-ost`/`pt-online-schema-change` for MySQL |
| Plans | `EXPLAIN (ANALYZE, BUFFERS)` (PostgreSQL), `EXPLAIN ANALYZE` (MySQL 8), actual execution plan (SQL Server) |
| Tests | pgTAP, tSQLt, dbt tests, Testcontainers from the host language |

## High-signal bug patterns
- **NULL semantics**: `col = NULL` (always unknown; use `IS NULL`), `NOT IN (subquery)` returning nothing when subquery has a NULL (use `NOT EXISTS`), `COUNT(col)` vs `COUNT(*)`, NULLs in `<>` comparisons.
- **Join fan-out**: joining one-to-many then `SUM` → double counting; `LEFT JOIN` turned into inner join by a `WHERE` on the right table.
- **`GROUP BY`** with non-aggregated columns (MySQL permissive mode returns arbitrary values).
- **Implicit type conversion** in predicates (`varchar_col = 123`) disabling indexes or producing wrong matches.
- **Non-sargable predicates**: functions on indexed columns (`WHERE DATE(created_at) = ...`, `LOWER(email) = ...` without expression index), leading `%` in `LIKE`.
- **Pagination** with `OFFSET` on large tables (slow, unstable without total ordering — add a unique tiebreaker to `ORDER BY`; prefer keyset pagination).
- **Time zones**: `timestamp` without time zone storing local times; `BETWEEN` on timestamps including the end boundary.
- **Concurrency**: read-modify-write without locks/isolation (lost updates) — use `UPDATE ... SET x = x + 1`, `SELECT ... FOR UPDATE`, or optimistic version columns; upsert races without unique constraint.
- **Migrations**: adding a `NOT NULL` column with default on huge tables (lock in older engines), creating indexes without `CONCURRENTLY` (PostgreSQL), renaming columns used by running code, non-reversible migrations.
- **`SELECT *`** in application queries and views (breaks on schema change, over-fetches).

## Security pitfalls
- Dynamic SQL built with string concatenation in application code or stored procedures (`EXEC(@sql)`) — parameterize (`sp_executesql`, `EXECUTE ... USING`), whitelist identifiers.
- Excessive privileges for app users (DDL rights, superuser); missing row-level security where tenants share tables.
- Sensitive data unencrypted / unmasked; PII in logs of slow-query output.

## Best practices checklist
- Every table has a primary key; foreign keys and `NOT NULL`/`CHECK`/`UNIQUE` constraints encode invariants.
- Index for the actual query patterns (check plans), not every column; composite index order matches predicates.
- Explicit column lists in `INSERT` and `SELECT`; consistent naming (snake_case, singular or plural consistently).
- Use CTEs for readability; window functions instead of self-joins for running totals/rankings.
- Transactions as short as possible; explicit isolation level where correctness depends on it.
- Money as `NUMERIC/DECIMAL`, never `FLOAT`; time as `timestamptz`/UTC.
- Migrations: expand → migrate → contract; backward compatible with the currently deployed code.

## Idiomatic fixes
```sql
-- before                                         -- after
WHERE id NOT IN (SELECT user_id FROM bans)        WHERE NOT EXISTS (SELECT 1 FROM bans b WHERE b.user_id = u.id)
WHERE DATE(created_at) = '2024-05-01'             WHERE created_at >= '2024-05-01' AND created_at < '2024-05-02'
LEFT JOIN o ON o.uid = u.id WHERE o.status='paid' LEFT JOIN o ON o.uid = u.id AND o.status = 'paid'
CREATE INDEX idx ON orders(customer_id);          CREATE INDEX CONCURRENTLY idx ON orders(customer_id);  -- PostgreSQL
```
