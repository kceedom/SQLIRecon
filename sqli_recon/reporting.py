"""Phase 2 outputs: findings.md, blocked-review.md, scan-results.jsonl, evidence/."""
from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from .models import Point
from .output import template_to_text
from .render import render_template
from .scan import PointResult


def _rendered_request_text(point: Point, payload: str) -> str:
    t = render_template(point.template, payload, point.position)
    return template_to_text(t)


def write_reports(out_dir: str | Path, results: list[PointResult],
                  points_by_id: dict[str, Point] | None = None) -> None:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    ev_dir = out / "evidence"
    ev_dir.mkdir(exist_ok=True)

    with open(out / "scan-results.jsonl", "w", encoding="utf-8") as fh:
        for r in results:
            fh.write(json.dumps(asdict(r), ensure_ascii=False) + "\n")

    confirmed = [r for r in results if r.state == "CONFIRMED"]
    suspected = [r for r in results if r.state == "SUSPECTED"]
    blocked = [r for r in results if r.state == "BLOCKED"]
    challenge = [r for r in results if r.state == "CHALLENGE"]
    format_gate = [r for r in results if r.state == "FORMAT_GATE"]
    errors = [r for r in results if r.state == "ERROR"]
    skipped = [r for r in results if r.state == "SKIPPED"]

    # ---- findings.md ----
    lines = ["# SQLIRecon — Findings", ""]
    lines.append(f"confirmed: {len(confirmed)} · suspected: {len(suspected)} · "
                 f"blocked: {len(blocked)} · challenge: {len(challenge)} · "
                 f"format_gate: {len(format_gate)} · skipped: {len(skipped)}")
    lines.append("")

    idx = 0
    for bucket in (confirmed, suspected):
        for r in bucket:
            idx += 1
            lines.append(f"## F{idx} — {r.state} — {r.dbms or 'unknown DBMS'} — "
                         f"{r.detection or 'n/a'}")
            lines.append("")
            lines.append(f"- point: `{r.point_id}` — {r.position} · `{r.param_path}` "
                         f"({r.request_id})")
            if r.payload is not None:
                lines.append(f"- payload: `{r.payload}`")
            lines.append("- evidence:")
            for ev in r.evidence:
                lines.append(f"  - {ev}")
            point = (points_by_id or {}).get(r.point_id)
            if point is not None and r.payload is not None:
                lines.append("")
                lines.append("```http")
                lines.append(_rendered_request_text(point, r.payload))
                lines.append("```")
            lines.append("")

    (out / "findings.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # ---- blocked-review.md ----
    bl = ["# SQLIRecon — WAF-blocked points (manual review)", ""]
    bl.append(f"Blocked points: {len(blocked)}")
    bl.append("")
    for r in blocked:
        bl.append(f"## {r.point_id} — {r.position} · `{r.param_path}` ({r.request_id})")
        bl.append("")
        bl.append(f"- blocked payload: `{r.payload}`")
        bl.append("- attempts:")
        for a in r.attempts:
            tag = f" [{a.blocked}]" if a.blocked else ""
            note = f" ({a.note})" if a.note else ""
            bl.append(f"  - {a.stage}: `{a.payload}` → status {a.status} · "
                      f"{a.length}B · {a.elapsed:.2f}s{tag}{note}")
        bl.append("")
    if challenge:
        bl.append("## Challenge pages (not the WAF-403 bucket)")
        bl.append("")
        for r in challenge:
            bl.append(f"- {r.point_id} — {r.position} · `{r.param_path}` — payload `{r.payload}`")
        bl.append("")
    if format_gate:
        bl.append("## Format-gate (not SQLi — validator rejects SQL-inert characters)")
        bl.append("")
        for r in format_gate:
            bl.append(f"- {r.point_id} — {r.position} · `{r.param_path}` — "
                      f"payload `{r.payload}`")
        bl.append("")
    if skipped:
        bl.append(f"## Skipped — {len(skipped)} points with dead baseline status")
        bl.append("")
    if errors:
        bl.append("## Baseline errors (point not testable)")
        bl.append("")
        for r in errors:
            bl.append(f"- {r.point_id} — {r.position} · `{r.param_path}` — {r.evidence}")
        bl.append("")
    (out / "blocked-review.md").write_text("\n".join(bl) + "\n", encoding="utf-8")

    # ---- evidence files (confirmed / suspected / blocked) ----
    for r in confirmed + suspected + blocked:
        lines = [f"point: {r.point_id}", f"state: {r.state}",
                 f"detection: {r.detection}", f"dbms: {r.dbms}",
                 f"payload: {r.payload}", "", "attempts:"]
        for a in r.attempts:
            lines.append(f"- [{a.stage}] payload={a.payload!r} status={a.status} "
                         f"len={a.length} elapsed={a.elapsed:.3f}s blocked={a.blocked} {a.note}")
        lines.append("")
        lines.append("evidence:")
        for ev in r.evidence:
            lines.append(f"- {ev}")
        point = (points_by_id or {}).get(r.point_id)
        if point is not None and r.payload is not None:
            lines.append("")
            lines.append("rendered request:")
            lines.append(_rendered_request_text(point, r.payload))
        (ev_dir / f"{r.point_id}.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
