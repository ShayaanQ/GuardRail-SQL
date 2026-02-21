from typing import Tuple, List, Optional
import sqlglot
from sqlglot import exp


def ensure_limit(expr: exp.Expression, default_limit: int) -> Tuple[exp.Expression, Optional[str]]:
    if not isinstance(expr, exp.Select):
        return expr, None

    if expr.args.get("limit") is not None:
        return expr, None

    new_expr = expr.copy()
    limit_node = exp.Limit(expression=exp.Literal.number(default_limit))
    new_expr.set("limit", limit_node)
    return new_expr, f"Added LIMIT {default_limit}"


def remove_banned_columns(expr: exp.Expression, banned_columns: List[str]) -> Tuple[exp.Expression, List[str]]:
    """
    Remove banned columns from SELECT projections when possible.
    - If query contains SELECT *, we cannot safely remove without schema knowledge.
    - If removing banned columns leaves no projections, we do not rewrite.
    """
    notes: List[str] = []
    banned = {c.lower() for c in (banned_columns or [])}

    if not banned or not isinstance(expr, exp.Select):
        return expr, notes

    projections = list(expr.expressions)  # SELECT <these>
    if not projections:
        return expr, notes

    # If SELECT * exists, we can't safely rewrite without introspecting schema
    has_star = any(isinstance(p, exp.Star) for p in projections)
    if has_star:
        notes.append("Cannot safely rewrite SELECT * with banned_columns (schema unknown)")
        return expr, notes

    kept: List[exp.Expression] = []
    removed: List[str] = []

    for p in projections:
        # Handles: SELECT password, users.password, password AS pw
        col = p.find(exp.Column)
        if col is not None:
            name = (col.name or "").lower()
            if name in banned:
                removed.append(col.name)
                continue

        kept.append(p)

    if removed:
        if not kept:
            notes.append(f"Blocked rewrite: all selected columns are banned ({', '.join(removed)})")
            return expr, notes

        new_expr = expr.copy()
        new_expr.set("expressions", kept)
        notes.append(f"Removed banned columns: {', '.join(removed)}")
        return new_expr, notes

    return expr, notes


def rewrite_sql(sql: str, default_limit: int = 500, banned_columns: Optional[List[str]] = None) -> Tuple[str, List[str]]:
    expr = sqlglot.parse_one(sql)
    notes: List[str] = []

    # 1) Remove banned columns (safe rewrite when possible)
    expr, n2 = remove_banned_columns(expr, banned_columns or [])
    notes.extend(n2)

    # 2) Ensure LIMIT
    expr, note = ensure_limit(expr, default_limit)
    if note:
        notes.append(note)

    return expr.sql(), notes
