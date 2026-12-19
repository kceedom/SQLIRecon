"""SQLIRecon command line interface (phase 1: points)."""
from __future__ import annotations

import argparse
import re
from pathlib import Path

from . import __version__
from .hints import build_hints
from .inputs import load_url_list, parse_burp_sitemap
from .models import RequestContext
from .output import write_jsonl, write_points_md, write_requests_jsonl
from .points import PointOptions, build_points
from .util import header_has, host_in_scope, is_static_url, normalize_url_for_dedup

WORDLIST_DIR = Path(__file__).parent / "wordlists"
DEFAULT_EXCLUDE_REGEX = (
    r"(?i)(logout|log-out|signout|sign-out|delete[-_/]?account|account[-_/]?delete|"
    r"unsubscribe|uitschrijven)"
)


def _load_name_list(path: str | None) -> list[str]:
    if not path:
        return []
    out: list[str] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                out.append(line)
    return out


def _read_header_file(path: str) -> list[list[str]]:
    out: list[list[str]] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            name, sep, val = line.partition(":")
            if sep:
                out.append([name.strip(), val.strip()])
    return out


def cmd_points(args) -> int:
    contexts: list[RequestContext] = []
    if args.burp:
        contexts += parse_burp_sitemap(args.burp)
    if args.urls:
        contexts += load_url_list(args.urls)
    if not contexts:
        print("error: no requests loaded — pass --urls and/or --burp")
        return 2

    scopes: list[str] = []
    for s in args.scope or []:
        scopes += [x.strip() for x in s.split(",") if x.strip()]
    exclude_re = re.compile(args.exclude_regex) if args.exclude_regex else None

    filtered: list[RequestContext] = []
    seen: set = set()
    for c in contexts:
        if not host_in_scope(c.url, scopes):
            continue
        if is_static_url(c.url):
            continue
        if exclude_re and exclude_re.search(c.url):
            continue
        key = (c.method.upper(), normalize_url_for_dedup(c.url), c.body or "")
        if key in seen:
            continue
        seen.add(key)
        filtered.append(c)

    # global headers (auth/CSRF tokens) — fill in only what is missing
    global_headers: list[list[str]] = []
    for h in args.header or []:
        name, sep, val = h.partition(":")
        if not sep:
            print(f"error: bad --header value (need 'Name: Value'): {h!r}")
            return 2
        global_headers.append([name.strip(), val.strip()])
    if args.headers_file:
        global_headers += _read_header_file(args.headers_file)
    if args.cookie:
        global_headers.append(["Cookie", args.cookie])

    for c in filtered:
        for name, val in global_headers:
            if not header_has(c.headers, name):
                c.headers.append([name, val])
        if c.content_type is None:
            for k, v in c.headers:
                if k.lower() == "content-type":
                    c.content_type = v
                    break

    for i, c in enumerate(filtered, 1):
        c.id = f"req_{i:04d}"

    if args.no_wordlist:
        wordlist: list[str] = []
    elif args.wordlist:
        wordlist = _load_name_list(args.wordlist)
    else:
        wordlist = _load_name_list(str(WORDLIST_DIR / "params_default.txt"))

    custom: list[str] = []
    if args.custom_params:
        custom += [x.strip() for x in args.custom_params.split(",") if x.strip()]
    if args.custom_params_file:
        custom += _load_name_list(args.custom_params_file)

    add_headers = _load_name_list(str(WORDLIST_DIR / "header_names.txt"))

    exclude_params: list[str] = []
    for x in args.exclude_params or []:
        exclude_params += [v.strip() for v in x.split(",") if v.strip()]

    opts = PointOptions(
        custom_params=custom,
        wordlist=wordlist,
        add_headers=add_headers,
        enable_variants=not args.no_variants,
        exclude_params=exclude_params,
    )

    all_points = []
    for c in filtered:
        all_points += build_points(c, opts)

    hints = build_hints(filtered, args.recon_dir, args.dbms_hint)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    write_jsonl(out_dir / "points.jsonl", [p.to_dict() for p in all_points])
    write_requests_jsonl(out_dir / "requests.jsonl", filtered)
    write_points_md(out_dir / "points.md", all_points, filtered, hints)

    print(f"requests: {len(filtered)} · points: {len(all_points)}")
    by_pos: dict[str, int] = {}
    for p in all_points:
        by_pos[p.position] = by_pos.get(p.position, 0) + 1
    for k in sorted(by_pos):
        print(f"  {k}: {by_pos[k]}")
    print(f"wrote {out_dir / 'points.jsonl'}, {out_dir / 'points.md'}, {out_dir / 'requests.jsonl'}")
    return 0


def cmd_scan(args) -> int:
    import json
    import os
    from dataclasses import asdict

    from .oob import HttpWorkbenchClient
    from .reporting import write_reports
    from .scan import (ScanOptions, Scanner, load_contexts, load_points,
                       load_results_jsonl)
    from .transport import HttpClient

    all_points = load_points(args.points)
    contexts = load_contexts(args.requests) if args.requests else []

    positions: list[str] = []
    for p in args.position or []:
        positions += [x.strip() for x in p.split(",") if x.strip()]
    points = all_points
    if positions:
        points = [p for p in points if p.position in positions]
    if args.max_points:
        points = points[:args.max_points]

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    results_path = out_dir / "scan-results.jsonl"

    prev_results = {}
    if getattr(args, "resume", False) and results_path.exists():
        prev_results = load_results_jsonl(results_path)
        pending = [p for p in points
                   if not (p.id in prev_results and prev_results[p.id].state != "ERROR")]
        print(f"resume: {len(prev_results)} prior results loaded, "
              f"{len(points) - len(pending)} done, {len(pending)} to scan")
        points = pending
    elif results_path.exists():
        results_path.unlink()

    print(f"scanning {len(points)} points ...")
    client = HttpClient(proxy=args.proxy, timeout=args.timeout,
                        delay=args.delay, rps=args.rps,
                        verify=not getattr(args, "insecure", False))
    oob = None
    if not args.no_oob and os.environ.get("HTTPWORKBENCH_API_KEY"):
        oob = HttpWorkbenchClient()
    skip_statuses = tuple(int(x) for x in re.findall(r"\d+", args.skip_status or ""))
    opts = ScanOptions(
        timeout=args.timeout, delay=args.delay, rps=args.rps,
        sleep=args.sleep, baseline_samples=args.baseline_samples,
        dbms_hint=args.dbms_hint, use_oob=not args.no_oob,
        oob_wait=args.oob_wait, extract=args.extract,
        user_agent=args.user_agent, neg_drift=args.neg_drift,
        pos_drift=args.pos_drift, max_time=args.max_time,
        skip_statuses=skip_statuses,
        transport_retries=args.retries,
        waf_variant_budget=args.waf_variant_budget,
        max_waf_blocks_per_stage=args.max_waf_blocks_per_stage,
    )
    scanner = Scanner(client, opts, contexts, oob_client=oob)

    import threading
    stop_first = getattr(args, "stop_first_per_request", False)
    confirmed_reqs: set[str] = set()
    lock = threading.Lock()
    ckpt_fh = open(results_path, "a", encoding="utf-8") if points else None

    def write_checkpoint(res):
        if ckpt_fh is None:
            return
        with lock:
            ckpt_fh.write(json.dumps(asdict(res), ensure_ascii=False) + "\n")
            ckpt_fh.flush()

    def scan_one(point):
        if stop_first:
            with lock:
                if point.request_id in confirmed_reqs:
                    return None
        res = scanner.scan_point(point)
        write_checkpoint(res)
        if stop_first and res.state == "CONFIRMED":
            with lock:
                confirmed_reqs.add(point.request_id)
        return res

    raw_results = []
    try:
        if args.threads and args.threads > 1:
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=args.threads) as ex:
                raw_results = list(ex.map(scan_one, points))
        else:
            for point in points:
                raw_results.append(scan_one(point))
    finally:
        if ckpt_fh is not None:
            try:
                ckpt_fh.close()
            except Exception:
                pass
        try:
            client.close()
        except Exception:
            pass

    pairs = [(p, r) for p, r in zip(points, raw_results) if r is not None]
    results = [r for _, r in pairs]
    for i, (point, res) in enumerate(pairs, 1):
        extra = f" ({res.detection}/{res.dbms})" if res.detection else ""
        print(f"[{i}/{len(pairs)}] {point.id} {point.position} "
              f"{point.param_path} -> {res.state}{extra}")
        if args.debug:
            for ev in res.evidence:
                print(f"    · {ev}")

    merged = dict(prev_results)
    for r in results:
        merged[r.point_id] = r
    ordered = [merged[p.id] for p in all_points if p.id in merged]
    points_by_id = {p.id: p for p in all_points}
    write_reports(args.out_dir, ordered, points_by_id)

    from .notify import Notifier
    notifier = Notifier(args.notify_discord, args.notify_telegram_token,
                        args.notify_telegram_chat)
    if notifier.configured:
        for point, res in pairs:
            if res.state not in ("CONFIRMED", "SUSPECTED"):
                continue
            text = (f"SQLIRecon — {res.state} — {res.detection or 'n/a'}/"
                    f"{res.dbms or '?'}\n"
                    f"point: {res.point_id} ({res.position} · {res.param_path})\n"
                    f"url: {point.template.url}\n"
                    f"payload: {res.payload}")
            if res.evidence:
                text += "\n" + "\n".join(f"- {e}" for e in res.evidence[:3])
            notifier.send(text)

    counts: dict[str, int] = {}
    for r in ordered:
        counts[r.state] = counts.get(r.state, 0) + 1
    print("results: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    print(f"wrote {Path(args.out_dir) / 'findings.md'}, "
          f"{Path(args.out_dir) / 'blocked-review.md'}, "
          f"{Path(args.out_dir) / 'scan-results.jsonl'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    from .util import load_dotenv
    load_dotenv()
    parser = argparse.ArgumentParser(
        prog="sqli-recon",
        description="Context-first SQL injection recon — point inventory then gated injection.",
    )
    parser.add_argument("--version", action="version", version=f"sqli-recon {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser(
        "points",
        help="Phase 1 — build the injection point inventory (sends no payloads)",
    )
    p.add_argument("--urls", help="Flat URL list file")
    p.add_argument("--burp", help="Burp Suite sitemap XML export")
    p.add_argument("--custom-params", help="Comma-separated extra param names (manual/Arjun)")
    p.add_argument("--custom-params-file", help="File of extra param names, one per line")
    p.add_argument("--header", action="append", default=[],
                   help="Extra header 'Name: Value' (repeatable; fills in only if missing)")
    p.add_argument("--cookie", help="Cookie header value to add if no Cookie header present")
    p.add_argument("--headers-file", help="File of 'Name: Value' header lines")
    p.add_argument("--scope", action="append", default=[],
                   help="In-scope host/domain (repeatable or comma-separated)")
    p.add_argument("--recon-dir", help="Optional recon notes dir to scan for DBMS keywords")
    p.add_argument("--no-wordlist", action="store_true", help="Disable built-in wordlist guessing")
    p.add_argument("--wordlist", help="Wordlist file replacing the built-in param wordlist")
    p.add_argument("--no-variants", action="store_true", help="Disable synthetic variant expansion")
    p.add_argument("--exclude-params", action="append", default=[],
                   help="Comma-separated param names to exclude as injection points "
                        "(still kept in request templates), e.g. csrf_token")
    p.add_argument("--out-dir", default=".", help="Output directory (default: .)")
    p.add_argument("--proxy", help="Proxy URL (e.g. http://127.0.0.1:8080) — phase 2")
    p.add_argument("--delay", type=float, default=None, help="Per-request delay seconds — phase 2")
    p.add_argument("--rps", type=float, default=None, help="Requests per second cap — phase 2")
    p.add_argument("--threads", type=int, default=1, help="Concurrency — phase 2")
    p.add_argument("--exclude-regex", default=DEFAULT_EXCLUDE_REGEX,
                   help="Skip URLs matching this regex")
    p.add_argument("--dbms-hint", default=None, help="Manual DBMS hint (e.g. oracle)")
    p.set_defaults(func=cmd_points)

    s = sub.add_parser("scan", help="Phase 2 — run the injection ladder on points.jsonl")
    s.add_argument("--points", required=True, help="points.jsonl from `points`")
    s.add_argument("--requests", help="requests.jsonl (optional; baseline + DBMS hints)")
    s.add_argument("--out-dir", default=".", help="Output directory (default: .)")
    s.add_argument("--proxy", help="Proxy URL (e.g. http://127.0.0.1:8080)")
    s.add_argument("--insecure", action="store_true",
                   help="Skip TLS verification (needed when proxying through Burp's CA)")
    s.add_argument("--delay", type=float, default=0.0, help="Per-request delay seconds")
    s.add_argument("--rps", type=float, default=None, help="Requests per second cap")
    s.add_argument("--threads", type=int, default=1,
                   help="Concurrent point scans (>1 can reduce time-based reliability)")
    s.add_argument("--timeout", type=float, default=25.0)
    s.add_argument("--sleep", type=float, default=5.0, help="Time-based delay seconds")
    s.add_argument("--neg-drift", type=float, default=0.1,
                   help="Allowed negative drift around expected sleep (s)")
    s.add_argument("--pos-drift", type=float, default=0.5,
                   help="Allowed positive drift around expected sleep (s)")
    s.add_argument("--max-time", type=float, default=30.0,
                   help="Maximum delta before treating a timing as an outlier (s)")
    s.add_argument("--baseline-samples", type=int, default=2)
    s.add_argument("--dbms-hint", default=None, help="Manual DBMS hint (e.g. oracle)")
    s.add_argument("--no-oob", action="store_true", help="Disable HTTP Workbench OOB stage")
    s.add_argument("--oob-wait", type=float, default=20.0)
    s.add_argument("--max-points", type=int, default=None)
    s.add_argument("--position", action="append", default=[],
                   help="Only scan these positions (repeatable/comma-separated)")
    s.add_argument("--extract", action="store_true",
                   help="After confirmation, run extraction (EXTRACTVALUE / ORDER BY count / blind)")
    s.add_argument("--user-agent", default=None, help="Override User-Agent for scan requests")
    s.add_argument("--debug", action="store_true", help="Print evidence lines per point")
    s.add_argument("--stop-first-per-request", action="store_true",
                   help="Skip remaining points of a request after first CONFIRMED (-spm equivalent)")
    s.add_argument("--resume", action="store_true",
                   help="Resume from out-dir/scan-results.jsonl: skip completed points "
                        "(re-attempts only ERROR points), appending new results")
    s.add_argument("--skip-status", default="404,410",
                   help="Comma-separated baseline HTTP statuses treated as dead "
                        "endpoints and skipped (default: 404,410; empty string disables)")
    s.add_argument("--retries", type=int, default=1,
                   help="Transport retries per request on connection failure")
    s.add_argument("--waf-variant-budget", type=int, default=16,
                   help="Max WAF-bypass variant requests per point")
    s.add_argument("--max-waf-blocks-per-stage", type=int, default=2,
                   help="Stop a ladder stage after this many WAF-blocked payloads")
    s.add_argument("--notify-discord", default=None,
                   help="Discord webhook URL — alert on confirmed/suspected findings")
    s.add_argument("--notify-telegram-token", default=None, help="Telegram bot token")
    s.add_argument("--notify-telegram-chat", default=None, help="Telegram chat id")
    s.set_defaults(func=cmd_scan)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
