"""Passive DBMS hints.

Only ranks candidate engines — never decides. Active oracle-based
identification happens in Phase 2.
"""
from __future__ import annotations

from pathlib import Path

from .models import RequestContext

KEYWORDS: dict[str, list[str]] = {
    "mysql": ["mysql", "mariadb", "mysqli", "pdo_mysql"],
    "postgresql": ["postgresql", "postgres", "pg_sql", "psycopg", "npgsql", "pg::"],
    "mssql": ["mssql", "sql server", "sqlserver", "system.data.sqlclient",
              "microsoft.data.sqlclient", "asp.net", "aspx"],
    "oracle": ["oracle", "ora-", "dbms_", "pl/sql", "demandware", "sfcc"],
    "sqlite": ["sqlite"],
    "mongodb": ["mongodb", "mongoose"],
    "bigquery": ["bigquery"],
    "snowflake": ["snowflake"],
    "redshift": ["redshift"],
}

DEFAULT_ORDER = [
    "mysql", "postgresql", "mssql", "oracle", "sqlite",
    "mongodb", "bigquery", "snowflake", "redshift",
]


def _scan(text: str, source: str, evidence: list[dict], seen: set) -> None:
    low = text.lower()
    for dbms, kws in KEYWORDS.items():
        if (dbms, source) in seen:
            continue
        for kw in kws:
            if kw in low:
                evidence.append({"dbms": dbms, "keyword": kw, "source": source})
                seen.add((dbms, source))
                break


def build_hints(contexts: list[RequestContext], recon_dir: str | None = None,
                dbms_hint: str | None = None) -> dict:
    evidence: list[dict] = []
    seen: set = set()

    for ctx in contexts:
        if ctx.response_headers:
            text = "; ".join(f"{k}: {v}" for k, v in ctx.response_headers)
            _scan(text, f"{ctx.id}:response_headers", evidence, seen)
        if ctx.response_body:
            _scan(ctx.response_body[:8000], f"{ctx.id}:response_body", evidence, seen)

    if recon_dir:
        root = Path(recon_dir)
        if root.is_dir():
            for p in sorted(root.rglob("*")):
                if p.is_file() and p.suffix.lower() in {".md", ".txt", ".json", ".jsonl"}:
                    try:
                        text = p.read_text(errors="replace")[:50000]
                    except OSError:
                        continue
                    _scan(text, f"recon:{p.name}", evidence, seen)

    score: dict[str, int] = {}
    for ev in evidence:
        score[ev["dbms"]] = score.get(ev["dbms"], 0) + 1

    order = sorted(
        DEFAULT_ORDER,
        key=lambda d: (-score.get(d, 0), DEFAULT_ORDER.index(d)),
    )

    if dbms_hint:
        hint = dbms_hint.strip().lower()
        if hint in DEFAULT_ORDER:
            order = [hint] + [d for d in order if d != hint]
            evidence.insert(0, {"dbms": hint, "keyword": "--dbms-hint", "source": "cli"})

    return {"order": order, "evidence": evidence}
