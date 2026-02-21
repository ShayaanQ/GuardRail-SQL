from typing import Optional
import sqlglot
from sqlglot import exp

def write_preview(sql: str) -> Optional[str]:
    """
    Convert DELETE/UPDATE into a safe preview query that counts affected rows.
    Returns preview SQL or None if not supported.
    """
    expr = sqlglot.parse_one(sql)

    if isinstance(expr, exp.Delete):
        table = expr.this
        where = expr.args.get("where")
        if where is None:
            return None
        preview = exp.select(exp.func("COUNT", exp.Star()).as_("affected_rows")).from_(table).where(where.this)
        return preview.sql()

    if isinstance(expr, exp.Update):
        table = expr.this
        where = expr.args.get("where")
        if where is None:
            return None
        preview = exp.select(exp.func("COUNT", exp.Star()).as_("affected_rows")).from_(table).where(where.this)
        return preview.sql()

    return None
