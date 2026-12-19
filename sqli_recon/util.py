"""Small shared helpers."""
from __future__ import annotations

import os
import re
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse, urlsplit, urlunsplit


def load_dotenv() -> None:
    """Load KEY=VALUE pairs from .env (cwd, then project root) into os.environ.

    Does not override variables already set in the environment.
    """
    candidates = [Path.cwd() / ".env", Path(__file__).resolve().parent.parent / ".env"]
    seen: set[Path] = set()
    for p in candidates:
        try:
            rp = p.resolve()
        except OSError:
            continue
        if rp in seen or not rp.is_file():
            continue
        seen.add(rp)
        try:
            text = rp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k:
                os.environ.setdefault(k, v)

STATIC_EXTENSIONS = {
    "jpg", "jpeg", "png", "gif", "svg", "webp", "ico", "bmp", "tiff",
    "css", "js", "mjs", "map", "woff", "woff2", "ttf", "eot", "otf",
    "mp4", "webm", "mp3", "ogg", "wav", "avi", "mov",
    "pdf", "zip", "gz", "tar", "rar", "7z",
}


def copy_headers(headers: list[list[str]]) -> list[list[str]]:
    return [[k, v] for k, v in headers]


def header_has(headers: list[list[str]], name: str) -> bool:
    ln = name.lower()
    return any(k.lower() == ln for k, _ in headers)


def header_values(headers: list[list[str]], name: str) -> list[str]:
    ln = name.lower()
    return [v for k, v in headers if k.lower() == ln]


def header_first(headers: list[list[str]], name: str) -> str | None:
    vals = header_values(headers, name)
    return vals[0] if vals else None


def header_set(headers: list[list[str]], name: str, value: str) -> list[list[str]]:
    """In-place: replace the first matching header or append."""
    ln = name.lower()
    for pair in headers:
        if pair[0].lower() == ln:
            pair[1] = value
            return headers
    headers.append([name, value])
    return headers


def normalize_url_for_dedup(url: str) -> str:
    """Trailing slash, query order, and fragment normalisation (from SSRF_Recon)."""
    parts = urlparse(url)
    path = parts.path.rstrip("/") or "/"
    query = urlencode(sorted(parse_qsl(parts.query, keep_blank_values=True)))
    return urlunparse((parts.scheme.lower(), parts.netloc.lower(), path, parts.params, query, ""))


def host_in_scope(url: str, scopes: list[str]) -> bool:
    if not scopes:
        return True
    host = (urlsplit(url).hostname or "").lower()
    for s in scopes:
        s = s.strip().lower()
        if not s:
            continue
        if host == s or host.endswith("." + s):
            return True
    return False


def is_static_url(url: str) -> bool:
    path = urlsplit(url).path.lower()
    if "." not in path.rsplit("/", 1)[-1]:
        return False
    ext = path.rsplit(".", 1)[-1]
    return ext in STATIC_EXTENSIONS


UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

IDENTIFIER_PARAM_NAMES = {
    "sort", "sortby", "sort_by", "order", "orderby", "order_by", "direction",
    "dir", "column", "col", "field", "fields", "filter", "where", "group",
    "groupby", "group_by", "limit", "offset", "select", "by",
}

TOKEN_HINTS = ("token", "session", "auth", "secret", "apikey", "api_key")
CSRF_HINTS = ("csrf", "xsrf", "authenticity_token")


def value_tags(name: str, value: str | None) -> list[str]:
    """Advisory tags from param name and observed value. Never a filter."""
    tags: list[str] = []
    lname = (name or "").lower()
    lval = (value or "").strip()

    if "@" in lval and "." in lval.rsplit("@", 1)[-1]:
        tags.append("email_like")
    if lval.lower() in {"true", "false", "yes", "no", "on", "off", "0", "1"}:
        tags.append("enum_or_bool")
    if lval.isdigit():
        tags.append("id_like")
    elif UUID_RE.match(lval):
        tags.append("id_like")
    elif re.fullmatch(r"[0-9a-fA-F]{16,}", lval):
        tags.append("id_like")

    if any(tok in lname for tok in CSRF_HINTS):
        tags.append("csrf")
    if any(tok in lname for tok in TOKEN_HINTS):
        tags.append("token_like")

    parts = [p for p in re.split(r"[_\-.]+|(?<=[a-z0-9])(?=[A-Z])", name or "") if p]
    if any(p.lower() in IDENTIFIER_PARAM_NAMES for p in parts):
        tags.append("identifier_param")

    return tags
