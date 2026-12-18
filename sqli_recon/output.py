"""Phase 1 outputs: points.jsonl, requests.jsonl and agent-reviewable points.md."""
from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from .models import Point, RequestContext, Template


def write_jsonl(path: str | Path, records: list[dict]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")


def write_requests_jsonl(path: str | Path, contexts: list[RequestContext]) -> None:
    write_jsonl(path, [asdict(c) for c in contexts])


def template_to_text(t: Template) -> str:
    lines = [f"{t.method} {t.url} HTTP/1.1"]
    for k, v in t.headers:
        lines.append(f"{k}: {v}")
    if t.body is not None:
        lines.append("")
        lines.append(t.body)
    return "\n".join(lines)


def _cell(s) -> str:
    if s is None:
        return ""
    return str(s).replace("|", "\\|").replace("\n", " ")[:200]


def write_points_md(path: str | Path, points: list[Point],
                    contexts: list[RequestContext], hints: dict | None = None) -> None:
    by_req: dict[str, list[Point]] = {}
    for p in points:
        by_req.setdefault(p.request_id, []).append(p)
    ctx_by_id = {c.id: c for c in contexts}

    lines: list[str] = []
    lines.append("# SQLIRecon — Injection Points")
    lines.append("")
    lines.append(f"Total: {len(points)} points across {len(by_req)} requests.")
    lines.append("")

    if hints and hints.get("evidence"):
        lines.append("## Passive DBMS hints (ranking only)")
        lines.append("")
        lines.append("Order: " + " → ".join(hints.get("order", [])))
        lines.append("")
        seen_ev = set()
        for ev in hints["evidence"]:
            key = (ev["dbms"], ev["source"])
            if key in seen_ev:
                continue
            seen_ev.add(key)
            lines.append(f"- {ev['dbms']}: `{ev['keyword']}` — {ev['source']}")
        lines.append("")

    for rid, rpoints in by_req.items():
        ctx = ctx_by_id.get(rid)
        title_url = ctx.url if ctx else rpoints[0].template.url
        lines.append(f"## {rid} — `{ctx.method if ctx else rpoints[0].template.method} {title_url}`")
        lines.append("")
        if ctx:
            lines.append(f"- source: {ctx.source} · content-type: {ctx.content_type or '—'}")
        lines.append(f"- points: {len(rpoints)}")
        lines.append("")
        lines.append("| id | method | position | param | original | origin | tags |")
        lines.append("|---|---|---|---|---|---|---|")
        for p in rpoints:
            lines.append(
                f"| {p.id} | {p.template.method} | {p.position} | `{_cell(p.param_path)}` | "
                f"`{_cell(p.original_value)}` | {p.origin} | {_cell(', '.join(p.tags))} |"
            )
        lines.append("")
        lines.append("### templates")
        lines.append("")
        for p in rpoints:
            lines.append(f"**{p.id}** — {p.position} — `{_cell(p.param_path)}`")
            lines.append("")
            lines.append("```http")
            lines.append(template_to_text(p.template))
            lines.append("```")
            lines.append("")

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
