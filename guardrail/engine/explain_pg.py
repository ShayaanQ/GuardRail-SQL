import json
from typing import Any, Dict, Optional, Tuple
import psycopg


def explain_query_pg(dsn: str, sql: str) -> Dict[str, Any]:
    """
    Runs EXPLAIN (FORMAT JSON) and returns the parsed JSON plan object.
    """
    with psycopg.connect(dsn) as conn:
        with conn.cursor() as cur:
            cur.execute(f"EXPLAIN (FORMAT JSON) {sql}")
            row = cur.fetchone()
            plan = row[0]
            if isinstance(plan, str):
                plan = json.loads(plan)
            return plan[0]  # JSON list with one root object


def extract_estimates(plan_obj: Dict[str, Any]) -> Tuple[Optional[float], Optional[float]]:
    plan = plan_obj.get("Plan", {})
    total_cost = plan.get("Total Cost")
    plan_rows = plan.get("Plan Rows")
    return total_cost, plan_rows
