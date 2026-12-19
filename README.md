# SQLIRecon

Context-first SQL injection recon — **point inventory first, gated injection second**.

Most SQLi tools take a URL list and a payload list and spray. SQLIRecon splits the job:

1. **Phase 1 — point inventory** (zero payloads): turn captured requests / URLs into a list of
   injection points, each carrying the full request template that reaches it.
2. **Phase 2 — injection** (gated ladder, in progress): per-point decision ladder, per-DBMS
   payload tables, context adapters, WAF handling, evidence-gated confirmation.

Full design: [SPEC.md](SPEC.md).

## Status

| Part | State |
|---|---|
| Phase 1 — point inventory | implemented |
| Phase 2 — injection ladder | core implemented (see SPEC for remaining) |

## Install

```
pip install -e .
```

## Usage (Phase 1)

```
sqli-recon points --urls urls.txt --burp sitemap.xml --out-dir out/
```

Common options:

```
--urls FILE                flat URL list
--burp FILE                Burp Suite sitemap XML export (full requests + responses)
--custom-params "a,b"      extra param names (manual / Arjun output), query + body only
--custom-params-file FILE
--header "Authorization: Bearer ..."   extra header, repeatable (fills in only if missing)
--cookie "session=..."     Cookie header to add if absent
--headers-file FILE
--scope example.com        in-scope host/domain filter (repeatable)
--recon-dir DIR            scan recon notes for DBMS keywords (passive hints)
--no-wordlist              disable built-in wordlist param guessing
--wordlist FILE            replace the built-in param wordlist
--no-variants              disable synthetic method / content-type variants
--out-dir DIR              output directory (default: .)
--dbms-hint oracle         manual DBMS hint
```

Phase 2 flags (accepted now, used next): `--proxy`, `--delay`, `--rps`, `--threads`.

## Usage (Phase 2)

```
export HTTPWORKBENCH_API_KEY="..."          # OOB confirmation (stage 5)
sqli-recon scan --points out/points.jsonl --requests out/requests.jsonl \
    --out-dir scan/ --proxy http://127.0.0.1:8080 --rps 5
```

Options: `--sleep 5`, `--neg-drift 0.1`, `--pos-drift 0.5`, `--max-time 30`,
`--baseline-samples 2`, `--timeout 25`, `--dbms-hint oracle`,
`--no-oob`, `--oob-wait 20`, `--max-points N`, `--position query --position json_value`,
`--extract` (post-confirmation: MySQL EXTRACTVALUE, ORDER BY column count, blind char-by-char),
`--threads N` (concurrent point scans; >1 can reduce time-based reliability),
`--user-agent STR`, `--debug`, `--stop-first-per-request` (sqltimer `-spm` equivalent),
`--notify-discord WEBHOOK`, `--notify-telegram-token TOKEN`, `--notify-telegram-chat CHAT_ID`,
`--resume` (skip completed points in `out-dir/scan-results.jsonl`, re-try ERROR ones),
`--skip-status 404,410` (dead-baseline statuses skipped as `SKIPPED`; empty disables),
`--retries 1`, `--waf-variant-budget 16`, `--max-waf-blocks-per-stage 2`.

Notifications are built in (no external `notify` binary): Discord webhook and/or Telegram bot
receive a message for every CONFIRMED / SUSPECTED finding. Env fallbacks:
`DISCORD_WEBHOOK_URL`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`.
A repo-local `.env` (git-ignored) is loaded automatically at startup.

Per-point ladder: baseline → quote-free numeric arithmetic oracle (`n-1`/`n-2` differential with
response controls) → error-based context break (+ break-and-repair) → boolean differential
(+ 5-engine fingerprint) → forced-error oracle → time-based blind → OOB confirm. Contexts cover
single/double quote, LIKE and parenthesis-closing/quote-free forms; time payloads include
per-DBMS alternate syntax and an OR-operator fallback when the primary payload is blocked by a WAF.
A WAF block is non-terminal: the blocked payload is recorded, the bypass mutator and the
remaining stages keep running (bounded by `--max-waf-blocks-per-stage` and
`--waf-variant-budget`); unresolved blocks are written to `blocked-review.md`.
Transport failures raise ERROR (retried `--retries` times); results are checkpointed to
`scan-results.jsonl` as they complete, so an interrupted run can be resumed with `--resume`.

Phase 2 outputs: `findings.md`, `blocked-review.md`, `scan-results.jsonl`, `evidence/`.

## Outputs

- `points.jsonl` — one record per injection point (full request template with `{{PAYLOAD}}`).
- `points.md` — agent-reviewable markdown: summary table per request + each template.
- `requests.jsonl` — the parsed request contexts.

## Point positions

query · path_segment (incl. mid-path and slug number) · header · header_added · host_header ·
cookie (every cookie separately) · post_form · multipart · multipart_filename · json_value ·
json_key · xml_text · xml_attr · graphql_var · graphql_arg — plus extra params
(`custom_param`, `wordlist`) in query + body, and synthetic variants (`method`, content-type
re-encoding). Every point is tagged (`observed` / `variant` / `custom_param` / `wordlist` /
`header_added`, plus advisory tags like `email_like`, `identifier_param`, `enum_or_bool`).

## Phase 2 (in progress)

Per-point ladder: baseline → error-based context break → boolean → forced-error oracle →
time-based blind → OOB confirmation (HTTP Workbench) → extraction. Per-DBMS primitives for
MySQL, PostgreSQL, MSSQL, Oracle, SQLite, MongoDB and cloud DW (BigQuery / Snowflake / Redshift).
WAF-blocked points go through the bypass layer and, if still unresolved, to `blocked-review.md`.

## Credits

- Parameter-name wordlist derived from the `sqli.json` gf pattern (coffinxp/GFpattren).
- Payload / mechanism knowledge from the internal hunt-sqli skill corpus.

## License

MIT — see [LICENSE](LICENSE).
