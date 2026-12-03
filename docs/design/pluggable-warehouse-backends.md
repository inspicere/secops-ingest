# Pluggable Warehouse Backends — Design

**Status:** proposed, 2026-12-03. Not scheduled. **Initial backends: PostgreSQL (reference),
MySQL and Microsoft SQL Server.** Until this is taken up, PostgreSQL is the only backend.

## 1. Why

Secret backends are already pluggable: `env`, `file`, `vault`, `delinea`, and anyone's own
through an entry point. The warehouse is not. Every layer below the connectors assumes
PostgreSQL:
- the driver (`psycopg`);
- the SQL dialect (`jsonb`, `ON CONFLICT`, `FILTER (WHERE …)`, `::` casts);
- declarative range partitioning, advisory locks, `ALTER DEFAULT PRIVILEGES`;
- `pg_catalog` introspection.

That rules out every operator whose infrastructure team supports a different database. Porting
the package to one other engine would trade one lock-in for another. This design makes the
warehouse a **backend**, with PostgreSQL as the reference implementation and MySQL and SQL Server
built against the same contract from the start. Three engines at once is deliberate: two would
let PostgreSQL's habits pass for the contract, and the third is what shows them up.

**Goals.**
- A deployment chooses its warehouse engine by configuration.
- Connectors and packs are written once and run on every backend.
- Every backend passes the same behavioural test suite.
- Core stays free of proprietary dependencies: each non-PostgreSQL backend is an optional
  extra, as `vault` and `delinea` are today.

**Non-goals.**
- Running one deployment across two engines.
- Migrating data between engines.
- An ORM. The package keeps writing SQL; the design decides where that SQL lives.
- MariaDB. Its JSON is a `LONGTEXT` alias with different functions, so it is not "MySQL" for
  this purpose. It can be a later backend.

**Supported versions** (initial): PostgreSQL 16+, MySQL 8.4 LTS, SQL Server 2022+. Section 9
gives the reasons for the minimums.

## 2. Where the SQL is today

Counted 2026-12-03, statements per module:

| Module | Statements | What it does |
|---|---|---|
| `schema/__init__.py` | 91 | DDL: raw tables, partitions, control schema, grants, freshness view |
| `transform/targets.py` | 61 | each target's upsert and DDL, as PostgreSQL text |
| `common/schema_check.py` | 20 | drift checks against `information_schema` and `pg_catalog` |
| `transform/runner.py` | 18 | transform ledger, watermark, chunking, coverage |
| `packs/__main__.py`, `packs/state.py` | 21 | pack enable/disable/drop |
| `common/db.py` | 11 | connection, run ledger, watermark, raw upsert |
| `holdout.py` | 5 | `control.source_state` |
| `transform/locks.py` | 2 | `pg_try_advisory_lock` per target |

Connectors contain no SQL. They yield records, and `to_row` returns
`(source_id, payload, event_time, run_id)`. That is the property the design builds on: the
**source contract is already engine-neutral**. Everything that has to change is below it.

## 3. The seams

### 3.1 A `WarehouseBackend` protocol

Registered under the entry point group `secops_ingest.warehouses`, chosen by
`SECOPS_WAREHOUSE_BACKEND` (`postgresql` by default, or `mysql`, `mssql`), as secret backends
are by `SECOPS_SECRETS_BACKEND`:

```python
class WarehouseBackend(Protocol):
    name: str                                    # "postgresql", "mysql", "mssql"
    def connect(self, credentials) -> Connection # DB-API 2 connection
    ledger: Ledger                               # run rows, watermarks, leases, source_state
    raw: RawStore                                # upsert_many(table, rows), partition upkeep
    schema: SchemaEmitter                        # DDL for raw, marts, control, grants
    introspect: Introspector                     # columns, views, routines (drift checks)
    locks: TargetLocks                           # try_lock / unlock a transform target
    dialect: Dialect                             # the expression helpers in 3.5
```

Each piece replaces SQL that now sits in the modules above. The PostgreSQL backend is
today's code moved behind the protocol, unchanged in behaviour. **Phase 1 ships only that
move**, and the whole existing suite is its test.

**Drivers**, each an optional extra:

| Backend | Driver | Licence | Extra |
|---|---|---|---|
| PostgreSQL | `psycopg` 3 | LGPL-3.0 | `[postgres]` (today) |
| MySQL | `PyMySQL` (pure Python) | MIT | `[mysql]` |
| SQL Server | `pyodbc` + Microsoft ODBC Driver 18 | MIT + Microsoft's driver licence (a system package, not a Python dependency) | `[mssql]` |

`PyMySQL` rather than Oracle's `mysql-connector-python` (GPL-2.0 with an exception) or
`mysqlclient` (a C build). Licence-clean, and nothing to compile on the host.

The three differ in parameter style (`%(name)s`, `%s`, `?`) and error classes. `connect` returns
a connection wrapped to accept the package's one style (`%(name)s`), and errors are mapped to
`UniqueViolation`, `LockNotAvailable`, `UndefinedColumn` and `StatementTimeout`, which the
runner already distinguishes.

How the credential reaches `connect` is backend-neutral. `resolve_conninfo`'s three forms
(static DSN, Vault lease, stored password via `SECOPS_DB_PASSWORD_SECRET`) become inputs every
backend accepts. A backend may add its own: SQL Server's Windows or Kerberos sign-in would
remove the stored password altogether.

### 3.2 Transform targets: declarative first, SQL as the escape hatch

This is the largest seam. A target today is a PostgreSQL `INSERT … SELECT … ON CONFLICT` string.
Most targets do the same four things:

1. extract fields from the JSON payload;
2. cast each one;
3. upsert on a key;
4. refresh a list of mutable columns.

So targets gain a **declarative form**:

```python
Target(
    name="snyk_issues", raw_table="raw_snyk.issues", fact_table="mart_fact_snyk_issues",
    key=("issue_id", "created_at"),
    columns=(
        Column("issue_id",   source_id()),
        Column("created_at", json("$.attributes.created_at"), "timestamptz", key=True),
        Column("severity",   json("$.attributes.effective_severity_level"), "text"),
        Column("ignored",    json("$.attributes.ignored"), "boolean", default=False),
        ...
    ),
)
```

Each backend compiles it to its own statement:

| | Extract | Upsert |
|---|---|---|
| PostgreSQL | `payload #>> '{attributes,created_at}'` | `INSERT … ON CONFLICT (key) DO UPDATE` |
| MySQL | `JSON_UNQUOTE(JSON_EXTRACT(payload, '$.attributes.created_at'))` | `INSERT … AS new ON DUPLICATE KEY UPDATE col = new.col` (8.0.19+ row alias; `VALUES()` is deprecated) |
| SQL Server | `JSON_VALUE(payload, '$.attributes.created_at')` | `MERGE … WITH (HOLDLOCK)`: plain `MERGE` is not safe under concurrent runs |

The JSON path is the shared vocabulary: MySQL and SQL Server use it natively, and PostgreSQL's
compiler turns it into a key path. Types are the package's own (`text`, `timestamptz`,
`boolean`, `integer`, `numeric`, `date`), mapped per backend.

Two MySQL traps the compiler has to handle. `ON DUPLICATE KEY` fires on *any* unique key, not
only the declared one, so a fact table may carry no unique index besides its key. And `->>`
exists in MySQL too, but takes a JSON path, not PostgreSQL's key, so the same text means
different things on the two engines. That is exactly why targets stop being SQL text.

Derivations that are not field extraction stay as SQL:
- fixability from a JSON array;
- the incident lifecycle join;
- rollups.

They become **per-dialect SQL** (`upsert_sql={"postgresql": …, "mysql": …, "mssql": …}`). JSON
arrays are `jsonb_array_elements` on PostgreSQL, `JSON_TABLE` on MySQL and `OPENJSON` on SQL
Server. A backend without SQL for a target refuses it at `pack enable`, by name. It never runs it
half-translated.

Considered and not chosen:
- **Transpiling PostgreSQL SQL at run time** (for example with SQLGlot): it moves the dialect
  bugs from review time to 3am.
- **An ORM or SQLAlchemy Core for every statement:** it rewrites code that works, and the hard
  cases (JSON paths, partition DDL) are the ones those tools abstract least.

SQLGlot remains useful as a *development* aid that drafts the other dialects for review.

### 3.3 Partitioning and retention

The contract every backend must honour:
- monthly partitions on an immutable time column;
- a catch-all for rows outside the window;
- dropping a month is a metadata operation, refused while coverage says the month has not been
  transformed.

| | Create | Catch-all | Add months | Roll off |
|---|---|---|---|---|
| PostgreSQL | `PARTITION BY RANGE` | `DEFAULT` partition | `CREATE TABLE … PARTITION OF` | `DROP TABLE` |
| MySQL | `PARTITION BY RANGE COLUMNS(event_time)` | a `p_past` below the window and `p_future VALUES LESS THAN (MAXVALUE)` | `REORGANIZE PARTITION p_future INTO (…)` | `ALTER TABLE … DROP PARTITION` |
| SQL Server | partition function + scheme | the first and last ranges are open-ended | `ALTER PARTITION FUNCTION … SPLIT RANGE` | `TRUNCATE TABLE … WITH (PARTITIONS (n))`, then `MERGE RANGE` |

MySQL's limits are known and acceptable:
- every unique key must include the partition column (already true: `(source_id, _event_time)`);
- a partitioned table cannot have foreign keys (none are used);
- partition-by-time needs a `DATETIME` column, not `TIMESTAMP` (see section 4).

The expiry gate's checks move into `RawStore`, so a backend cannot implement roll-off without
them.

### 3.4 Grants: a capability matrix, rendered per backend

Four roles, defined by what each may do, not by `GRANT` text:

| Role | Raw | Marts | Control |
|---|---|---|---|
| ingest | write its own source's | — | write its own run rows, watermark, source state |
| transform | read | write | write its transform rows |
| read (BI) | **none** | read | read |
| monitor | — | — | read |

"The read role never sees raw" is the property the existing grants test proves on PostgreSQL.
The conformance suite proves it on every backend.

| | Namespaces | New tables are covered by |
|---|---|---|
| PostgreSQL | schemas in one database | `ALTER DEFAULT PRIVILEGES` |
| MySQL | a database is a schema: `raw_snyk`, `control`, `mart` are databases on one server | grants on `database.*`, which cover tables created later |
| SQL Server | schemas in one database | grants on the schema |

The mart tables keep their `mart_` prefix in one namespace. MySQL calls it a database and the
others a schema, and the emitter hides the difference.

### 3.5 Expression helpers for reporting SQL

Dashboards and other consumers write native SQL against the marts. The constructs they lean on
differ by engine:

| Need | PostgreSQL | MySQL 8.4 | SQL Server 2022 |
|---|---|---|---|
| truncate to week | `date_trunc('week', x)` | `DATE_SUB(DATE(x), INTERVAL WEEKDAY(x) DAY)` | `DATETRUNC(week, x)` |
| N days ago | `now() - interval '7 days'` | `UTC_TIMESTAMP(6) - INTERVAL 7 DAY` | `DATEADD(day, -7, SYSDATETIMEOFFSET())` |
| conditional count | `count(*) FILTER (WHERE c)` | `SUM(c)`: a boolean is 0/1 | `SUM(CASE WHEN c THEN 1 ELSE 0 END)` |
| percentile | `percentile_cont(.5) WITHIN GROUP (ORDER BY x)` | **none built in**: emulated with `ROW_NUMBER()`/`COUNT() OVER` and interpolation | `PERCENTILE_CONT(.5) WITHIN GROUP (ORDER BY x) OVER (…)`: a window, not an aggregate |
| case-insensitive match | `ILIKE` | `LIKE` under the column's default collation | `LIKE` under a case-insensitive collation |

`Dialect` exposes these as functions (`trunc_week(x)`, `days_ago(n)`, `count_where(c)`,
`percentile(p, x, group_by)`, `contains(col, param)`). Reporting code written with them is
portable. `percentile` returns a subquery rather than an expression, because only PostgreSQL
has it as an aggregate. The package's own consumers (the freshness view, the coverage queries)
use the helpers first.

## 4. Semantics a backend must pin down

The SQL rewrite is the visible work. The things below are what break silently, so each is a
conformance test, not a convention:

- **Case sensitivity.** Vendor ids are case-sensitive. Both other engines' default collations
  are not, and MySQL's default (`utf8mb4_0900_ai_ci`) is accent-insensitive too. Two ids
  differing only in case would collide in a primary key and merge two records. Key and id
  columns use a binary collation (`utf8mb4_bin`; a `_BIN2` collation on SQL Server). Text the
  dashboards search keeps the case-insensitive default, which is what `contains` relies on.
- **Time.** Every stored time is an instant.
  - PostgreSQL stores `timestamptz`, SQL Server `datetimeoffset`.
  - MySQL has no offset-carrying type. Its `TIMESTAMP` ends in 2038, and converts through the
    session time zone. So MySQL stores **UTC in `DATETIME(6)`**, and the backend sets the
    session to `+00:00` on connect, so nothing converts silently.
  - "Now" means wall-clock time at the statement, not transaction start: `clock_timestamp()`,
    `UTC_TIMESTAMP(6)`, `SYSDATETIMEOFFSET()`. PostgreSQL's `now()` once made the run ledger
    record a run's start as its end.
- **Upsert under concurrency.** Two runs landing the same id must yield one row with the later
  payload, never an error and never two rows.
- **Locks.** A transform target held by one runner is refused to another, and released when its
  session dies. PostgreSQL: `pg_try_advisory_lock`. MySQL: `GET_LOCK(name, 0)`, whose names are
  global to the server, so they are prefixed with the warehouse name. SQL Server: `sp_getapplock`
  with `@LockOwner = 'Session'`.
- **Transactional DDL.** PostgreSQL and SQL Server roll back a failed schema change. MySQL
  commits each DDL statement implicitly, so a schema apply that fails half-way is left half
  done. Every statement the emitter writes is idempotent (`IF NOT EXISTS`, guarded) for that
  reason, and the conformance suite re-applies the schema after a forced failure.
- **JSON.** A payload that round-trips through raw and back is equivalent, apart from the NUL
  characters the package already strips. Unicode survives (`utf8mb4` on MySQL, `nvarchar` on
  SQL Server). Raw payloads use the engine's JSON type where it has one (`jsonb`, MySQL `JSON`)
  and `nvarchar(max)` with an `ISJSON` check on SQL Server 2022.
- **Statement time limits.** A long transform is chunked, and a backend must report a cancelled
  statement as a timeout so the runner's chunking applies. MySQL's `max_execution_time` governs
  only `SELECT`, so the MySQL backend enforces the transform deadline from the client, with a
  read timeout and `KILL QUERY` on a second connection.

## 5. Testing: one suite, every backend

The live-database tests become a **backend conformance suite**, parametrised by backend. In CI
each backend gets its own job with its own container, as the OpenBao job does for secret
backends:
- PostgreSQL: `postgres:16`.
- MySQL: `mysql:8.4`.
- SQL Server: Microsoft's container image, run as the Developer edition, which is licensed for
  development and test.

A backend is supported when it passes the whole suite, which covers:
- the run ledger and watermark progression;
- chunked transforms and the wind-down;
- leases and locks;
- the grants matrix;
- partition upkeep and the expiry gate;
- every target's behavioural tests, which assert on rows, not SQL text;
- the section 4 semantics, each with a test written to fail on the naive implementation (a
  case-colliding id, a non-UTC session, two concurrent upserts, a half-applied schema).

## 6. Things this does not solve

- **A BI tool's own database.** Metabase keeps its application data in PostgreSQL,
  MySQL/MariaDB or H2, and not in SQL Server.
  - A MySQL deployment can use one engine for both.
  - A SQL Server-only deployment can point Metabase's *questions* at a SQL Server warehouse, but
    Metabase itself still needs PostgreSQL or MySQL. That is the deployment's to decide.
- **Dashboards written in PostgreSQL SQL** keep working only on PostgreSQL until they are
  rewritten with the helpers in 3.5.
- **Editions and sizing.** SQL Server Express is capped at 10 GB per database, which a
  warehouse holding alert-level data outgrows within months, so a real deployment needs
  Standard or above. MySQL Community has no such cap.

## 7. Phases

1. **Seams, PostgreSQL only.** Move today's SQL behind `WarehouseBackend`. No behaviour change;
   the existing suite is the test.
2. **Declarative targets.** Convert the targets that are field extraction. The others keep
   their SQL as the `postgresql` dialect entry.
3. **Conformance suite.** Parametrise the live-database tests by backend, with the section 4
   tests added.
4. **MySQL backend** (`[mysql]`), then **SQL Server backend** (`[mssql]`). Each covers the
   driver, DDL, partitions, upsert, locks, grants, and the per-dialect SQL for the targets that
   need it. Each is done when the suite passes.

   MySQL goes first because it needs no proprietary system package in CI, and because its gaps
   (no time zone type, no percentile, non-transactional DDL) are the ones most likely to show
   up a PostgreSQL assumption left in the contract.
5. **Reporting helpers** (3.5), then the consumers that want portability adopt them.

Phases 1 and 2 are worth doing on their own: they make targets shorter and reviewable even if
no second backend ever ships.

## 8. Open questions

- Declarative targets: is a JSON path the right vocabulary? It is native to MySQL and SQL
  Server and compiles to PostgreSQL. A nested key list is simpler to compile but reads worse.
- Should packs be allowed to declare targets for a subset of backends
  (`backends={"postgresql"}`), or must a published pack cover all three?
- Whether to accept MySQL 8.0 as well as 8.4 LTS. 8.0 reached end of life in April 2026, so the
  proposal is 8.4 only.

## 9. Why these minimum versions

- **PostgreSQL 16:** what the package is tested on today.
- **MySQL 8.4 LTS:**
  - `JSON_TABLE`, window functions and `INSERT … AS new` row aliases are all needed;
  - it is the current long-term-support line.
- **SQL Server 2022:** `DATETRUNC`, `GREATEST`/`LEAST` and `GENERATE_SERIES` keep the helpers
  simple. Supporting 2019 would mean workarounds in each one.
