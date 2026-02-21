# GuardRail SQL

**GuardRail SQL** is a policy‑driven SQL safety and governance tool that validates, rewrites, and blocks queries *before* they ever hit a production database. It is designed to prevent data incidents, performance blowups, and unsafe writes using **AST‑based analysis**, **environment‑aware rules**, and **Postgres EXPLAIN cost budgets**.

This project intentionally mirrors the kind of internal tooling used by data platforms, SRE teams, and backend infrastructure groups at real companies.

---

## What GuardRail SQL Does

GuardRail SQL sits between users and a database and enforces rules defined as **policy‑as‑code**:

* Blocks unsafe or destructive queries
* Automatically rewrites queries into safer forms
* Enforces data governance (PII, banned tables)
* Prevents expensive queries using Postgres EXPLAIN
* Locks down writes in production environments
* Generates safe previews for destructive operations
* Records all decisions in a tamper‑evident audit log

---

## Core Features

### 1. AST‑Based SQL Analysis

* Queries are parsed into an **Abstract Syntax Tree (AST)** using `sqlglot`
* Rules are enforced semantically (not regex‑based)
* Accurate detection of statements, columns, tables, LIMITs, and WHERE clauses

---

### 2. Safe Query Rewrites

GuardRail can automatically rewrite unsafe queries:

| Original Query                      | Rewritten Output                         |
| ----------------------------------- | ---------------------------------------- |
| `SELECT relname FROM pg_class`      | `SELECT relname FROM pg_class LIMIT 500` |
| `SELECT email, password FROM users` | `SELECT email FROM users LIMIT 500`      |

Rewrites are transparent and logged.

---

### 3. PII & Data Governance

* Block access to banned columns (e.g. `password`, `ssn`)
* Block access to banned tables
* `SELECT *` is prohibited when PII policies are enabled (PII leakage prevention)

---

### 4. Performance Guardrails (EXPLAIN Budgets)

GuardRail integrates with Postgres:

* Runs `EXPLAIN (FORMAT JSON)` on SELECT queries
* Extracts estimated **total cost** and **row count**
* Blocks queries exceeding configured thresholds *before execution*

This prevents accidental full‑table scans and expensive analytics queries in production.

---

### 5. Environment‑Aware Controls (dev / staging / prod)

Policies support environment overrides:

* **dev** – writes allowed (with safety checks)
* **staging** – configurable
* **prod** – writes blocked by default

Example:

```bash
python -m guardrail.cli check "DELETE FROM users WHERE id = 5" --env prod
```

Result:

```
BLOCKED ❌
- Writes blocked in env=prod
- Preview available: SELECT COUNT(*) AS affected_rows FROM users WHERE id = 5
```

---

### 6. Write Preview Mode

For `DELETE` and `UPDATE` statements, GuardRail can generate a **safe preview query**:

```sql
DELETE FROM users WHERE active = false
```

Becomes:

```sql
SELECT COUNT(*) AS affected_rows FROM users WHERE active = false
```

This allows operators to understand blast radius before approving changes.

---

### 7. Tamper‑Evident Audit Log

* Every check and rewrite is logged
* Logs are chained using cryptographic hashes
* Detects deletion or modification of past entries

This provides accountability and traceability for all query decisions.

---

## Why This Project Matters

GuardRail SQL demonstrates:

* Systems thinking
* Production risk awareness
* Data governance best practices
* Real‑world backend tooling design

This is **not** a CRUD app — it’s internal infrastructure.

---

## 🛠️ Tech Stack

* **Python 3.9**
* **sqlglot** – SQL AST parsing
* **Typer** – CLI framework
* **PostgreSQL** – query planning + EXPLAIN
* **Docker** – local Postgres environment
* **YAML** – policy‑as‑code

---

## ▶️ Demo (2 minutes)

```bash
# Safe SELECT
python3 -m guardrail.cli check "select relname from pg_class limit 10"

# Missing LIMIT
python3 -m guardrail.cli check "select relname from pg_class"
python3 -m guardrail.cli fix   "select relname from pg_class"

# PII violation
python3 -m guardrail.cli check "select password from users limit 10"

# Prod write lockdown
python3 -m guardrail.cli check "delete from users where id = 1" --env prod
```

---
