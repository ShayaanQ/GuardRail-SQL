from pathlib import Path
from typing import List, Tuple

import typer
from rich import print
import yaml
import sqlglot
from sqlglot import exp

from guardrail.engine.audit import append_audit
from guardrail.engine.rewrite import rewrite_sql
from guardrail.engine.preview import write_preview

# Optional EXPLAIN budgets (Postgres)
try:
    from guardrail.engine.explain_pg import explain_query_pg, extract_estimates
except Exception:  # keeps CLI usable even if psycopg isn't installed yet
    explain_query_pg = None
    extract_estimates = None

app = typer.Typer()
DEFAULT_POLICY = Path("policies/default.yml")


def load_policy(path: Path) -> dict:
    if not path.exists():
        raise FileNotFoundError(f"Policy file not found: {path}")
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def apply_env(policy: dict, env: str) -> dict:
    """
    Apply env_overrides[env] into policy.rules.
    """
    policy = dict(policy)
    overrides = (policy.get("env_overrides") or {}).get(env, {})
    rules = dict(policy.get("rules") or {})
    rules.update(overrides)
    policy["rules"] = rules
    policy["env"] = env
    return policy


def _contains_banned_table(expr: exp.Expression, banned_tables: List[str]) -> List[str]:
    banned = {t.lower() for t in (banned_tables or [])}
    hits: List[str] = []
    for table in expr.find_all(exp.Table):
        name = (table.name or "").lower()
        if name in banned:
            hits.append(table.name)
    return hits


def _contains_banned_columns(expr: exp.Expression, banned_columns: List[str]) -> List[str]:
    banned = {c.lower() for c in (banned_columns or [])}
    hits: List[str] = []
    for col in expr.find_all(exp.Column):
        name = (col.name or "").lower()
        if name in banned:
            hits.append(col.name)
    return hits


def analyze(sql: str, policy: dict) -> Tuple[bool, List[str]]:
    reasons: List[str] = []

    try:
        expr = sqlglot.parse_one(sql)
    except Exception as e:
        return False, [f"Parse error: {e}"]

    rules = policy.get("rules", {})
    stmt_type = expr.key.upper()

    # Rule: block certain statements
    blocked = set(rules.get("block_statements") or [])
    if stmt_type in blocked:
        reasons.append(f"Statement blocked by policy: {stmt_type}")

    # Rule: WHERE required for writes
    if rules.get("require_where_for_writes", True) and stmt_type in {"DELETE", "UPDATE"}:
        if expr.args.get("where") is None:
            reasons.append(f"{stmt_type} must include WHERE")

    # Rule: LIMIT required for SELECT
    if rules.get("require_limit_for_select", True) and stmt_type == "SELECT":
        if expr.args.get("limit") is None:
            reasons.append("SELECT must include LIMIT")

    # Rule: banned tables
    banned_tables = rules.get("banned_tables") or []
    bad_tables = _contains_banned_table(expr, banned_tables)
    if bad_tables:
        reasons.append(f"Query references banned table(s): {', '.join(sorted(set(bad_tables)))}")

    # Rule: banned columns / PII
    banned_columns = rules.get("banned_columns") or []
    if banned_columns:
        bad_cols = _contains_banned_columns(expr, banned_columns)
        if bad_cols:
            reasons.append(f"Query selects/references banned column(s): {', '.join(sorted(set(bad_cols)))}")

        # Strong rule: SELECT * is not allowed when banned_columns exist (could include PII)
        if stmt_type == "SELECT":
            projections = list(expr.expressions)
            has_star = any(isinstance(p, exp.Star) for p in projections)
            if has_star:
                reasons.append("SELECT * not allowed when banned_columns policy is enabled (PII risk)")

    # Env rule: block writes (prod lockdown)
    if rules.get("block_writes", False) and stmt_type in {"DELETE", "UPDATE", "INSERT"}:
        reasons.append(f"Writes blocked in env={policy.get('env')} (policy: block_writes=true)")

        # Provide preview suggestion for DELETE/UPDATE
        if stmt_type in {"DELETE", "UPDATE"}:
            try:
                prev = write_preview(sql)
                if prev:
                    reasons.append(f"Preview available: {prev}")
            except Exception:
                pass

    if reasons:
        return False, reasons


    # Rule: EXPLAIN budgets (Postgres) – only for SELECT
    budgets = (rules.get("explain_budgets") or {})
    if budgets.get("enabled", False) and stmt_type == "SELECT":
        dsn = rules.get("postgres_dsn")
        if not dsn:
            reasons.append("EXPLAIN budgets enabled but postgres_dsn not set in policy")
        else:
            if explain_query_pg is None or extract_estimates is None:
                reasons.append("EXPLAIN budgets enabled but psycopg/explain module not available")
            else:
                try:
                    plan_obj = explain_query_pg(dsn, sql)
                    total_cost, plan_rows = extract_estimates(plan_obj)

                    max_cost = budgets.get("max_total_cost")
                    max_rows = budgets.get("max_rows")

                    if max_cost is not None and total_cost is not None and float(total_cost) > float(max_cost):
                        reasons.append(f"Query estimated cost too high: {total_cost} > {max_cost}")

                    if max_rows is not None and plan_rows is not None and float(plan_rows) > float(max_rows):
                        reasons.append(f"Query estimated rows too high: {plan_rows} > {max_rows}")

                except Exception as e:
                    reasons.append(f"EXPLAIN failed: {e}")

    return (len(reasons) == 0), reasons


def audit(policy: dict, payload: dict) -> None:
    audit_cfg = policy.get("audit", {})
    if not audit_cfg.get("enabled", True):
        return
    audit_path = Path(audit_cfg.get("file", "audit.jsonl"))
    tamper = bool(audit_cfg.get("tamper_evident", True))
    append_audit(audit_path, payload, tamper_evident=tamper)


@app.command()
def check(
    sql: str = typer.Argument(..., help="SQL query to validate"),
    policy_file: Path = typer.Option(DEFAULT_POLICY, "--policy", "-p"),
    env: str = typer.Option(None, "--env", help="Environment (dev/staging/prod). Overrides policy env."),
):
    policy = load_policy(policy_file)
    env_name = env or policy.get("env", "dev")
    policy = apply_env(policy, env_name)

    ok, reasons = analyze(sql, policy)

    audit(policy, {
        "action": "check",
        "env": env_name,
        "sql": sql,
        "allowed": ok,
        "reasons": reasons,
        "policy": str(policy_file),
    })

    if ok:
        print("[bold green]ALLOWED[/bold green] ✅")
    else:
        print("[bold red]BLOCKED[/bold red] ❌")
        for r in reasons:
            print(f" - {str(r).replace(chr(10), ' ')}")
        raise typer.Exit(code=2)


@app.command()
def fix(
    sql: str = typer.Argument(..., help="SQL query to rewrite safely"),
    policy_file: Path = typer.Option(DEFAULT_POLICY, "--policy", "-p"),
    env: str = typer.Option(None, "--env", help="Environment (dev/staging/prod). Overrides policy env."),
):
    policy = load_policy(policy_file)
    env_name = env or policy.get("env", "dev")
    policy = apply_env(policy, env_name)

    rules = policy.get("rules", {})
    default_limit = int(rules.get("default_limit", 500))
    banned_columns = rules.get("banned_columns") or []

    new_sql, notes = rewrite_sql(sql, default_limit=default_limit, banned_columns=banned_columns)

    audit(policy, {
        "action": "fix",
        "env": env_name,
        "sql": sql,
        "rewritten_sql": new_sql,
        "notes": notes,
        "policy": str(policy_file),
    })

    print("[bold cyan]REWRITE[/bold cyan] ✍️")
    for n in notes or ["No changes needed"]:
        print(f" - {n}")
    print("\n[bold]Before:[/bold]")
    print(sql)
    print("\n[bold]After:[/bold]")
    print(new_sql)


if __name__ == "__main__":
    app()
