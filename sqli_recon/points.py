"""Phase 1 — point inventory builder.

Turns a RequestContext into every injection point (one Point per place a
payload can go), each carrying a full request template with {{PAYLOAD}} in
exactly that spot. Sends nothing.

Position types:
  query, path_segment, header, header_added, host_header, cookie,
  post_form, multipart, multipart_filename, json_value, json_key,
  xml_text, xml_attr, graphql_var, graphql_arg
Plus extra params (custom_param / wordlist) in query + body, and synthetic
variants (method + content-type re-encoding).
"""
from __future__ import annotations

import copy
import json
import re
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from urllib.parse import quote_plus, unquote, unquote_plus, urlsplit, urlunsplit

from . import multipart as mp
from .models import PAYLOAD, Point, RequestContext, Template
from .util import (
    UUID_RE,
    copy_headers,
    header_set,
    value_tags,
)

BODY_METHODS = ("POST", "PUT", "PATCH")
STATE_CHANGING_METHODS = ("POST", "PUT", "PATCH", "DELETE")

# Structural / protocol headers that are never a useful value-injection point
# (content-type is handled by the variant layer; cookie/host have their own positions).
SKIP_HEADER_INJECTION = {
    "content-length", "host", "cookie", "connection",
    "accept-encoding", "transfer-encoding", "content-type",
}

ENC_CT = {
    "json": "application/json",
    "form": "application/x-www-form-urlencoded",
    "multipart": "multipart/form-data; boundary=SQLIRECONBOUNDARY",
    "xml": "application/xml",
}
ENC_META = {
    "json": ("json_value", "json"),
    "form": ("post_form", "form"),
    "multipart": ("multipart", "multipart"),
    "xml": ("xml_text", "xml"),
}
MULTIPART_BOUNDARY = "SQLIRECONBOUNDARY"


@dataclass
class PointOptions:
    custom_params: list[str] = field(default_factory=list)
    wordlist: list[str] = field(default_factory=list)
    add_headers: list[str] = field(default_factory=list)
    enable_variants: bool = True
    exclude_params: list[str] = field(default_factory=list)


def _pid() -> str:
    return "pt_" + uuid.uuid4().hex[:10]


def _mk(ctx: RequestContext, origin: str, position: str, param_path: str,
        original_value: str | None, tags: list[str], template: Template,
        synthetic: bool) -> Point:
    return Point(
        id=_pid(), request_id=ctx.id, origin=origin, position=position,
        param_path=param_path, original_value=original_value, tags=tags,
        synthetic=synthetic, template=template,
    )


def _tmpl(ctx: RequestContext, *, method: str | None = None, url: str | None = None,
          headers: list[list[str]] | None = None, body: str | None = None,
          _keep_body: bool = True) -> Template:
    """Build a template, defaulting to the context's own values."""
    return Template(
        method=method if method is not None else ctx.method,
        url=url if url is not None else ctx.url,
        headers=headers if headers is not None else copy_headers(ctx.headers),
        body=body if body is not None else (ctx.body if _keep_body else None),
    )


# ---------------------------------------------------------------------------
# query
# ---------------------------------------------------------------------------

def _query_points(ctx: RequestContext) -> list[Point]:
    parts = urlsplit(ctx.url)
    if not parts.query:
        return []
    items = parts.query.split("&")
    counts: dict[str, int] = {}
    out: list[Point] = []
    for idx, item in enumerate(items):
        key_raw, _, val_raw = item.partition("=")
        key = unquote_plus(key_raw)
        n = counts.get(key, 0)
        counts[key] = n + 1
        label = key if n == 0 else f"{key}[{n}]"
        new_items = list(items)
        new_items[idx] = f"{key_raw}={PAYLOAD}"
        new_url = urlunsplit(parts._replace(query="&".join(new_items)))
        val = unquote_plus(val_raw)
        out.append(_mk(
            ctx, "observed", "query", label, val,
            ["query"] + value_tags(key, val),
            _tmpl(ctx, url=new_url), synthetic=False,
        ))
    return out


# ---------------------------------------------------------------------------
# path segments
# ---------------------------------------------------------------------------

def _looks_like_path_param(seg: str) -> bool:
    if re.fullmatch(r"\d+", seg):
        return True
    if UUID_RE.match(seg):
        return True
    if re.search(r"\d", seg) and re.search(r"[A-Za-z]", seg):
        return True
    if len(seg) >= 16 and re.fullmatch(r"[0-9a-fA-F]+", seg):
        return True
    return False


def _path_points(ctx: RequestContext) -> list[Point]:
    parts = urlsplit(ctx.url)
    segs = parts.path.split("/")
    out: list[Point] = []
    nonempty_idx = 0
    for i, seg in enumerate(segs):
        if not seg:
            continue
        idx = nonempty_idx
        nonempty_idx += 1
        decoded = unquote(seg)
        base_tags = ["path_segment"] + (
            ["path_param_likely"] if _looks_like_path_param(decoded) else ["path_static"]
        )

        new_segs = list(segs)
        new_segs[i] = PAYLOAD
        new_url = urlunsplit(parts._replace(path="/".join(new_segs)))
        out.append(_mk(ctx, "observed", "path_segment", f"path[{idx}]", decoded,
                       list(base_tags), _tmpl(ctx, url=new_url), synthetic=False))

        # slug-embedded number, e.g. faq-6.html -> faq-{{PAYLOAD}}.html
        m = re.fullmatch(r"(.*?)(\d+)(\.[A-Za-z0-9]+)?", decoded)
        if m:
            prefix, num, suffix = m.group(1), m.group(2), m.group(3) or ""
            if prefix or suffix:
                sub_segs = list(segs)
                sub_segs[i] = prefix + PAYLOAD + suffix
                sub_url = urlunsplit(parts._replace(path="/".join(sub_segs)))
                out.append(_mk(ctx, "observed", "path_segment", f"path[{idx}]#num", num,
                               list(base_tags) + ["path_slug_number"],
                               _tmpl(ctx, url=sub_url), synthetic=False))
    return out


# ---------------------------------------------------------------------------
# headers / host
# ---------------------------------------------------------------------------

def _header_points(ctx: RequestContext) -> list[Point]:
    out: list[Point] = []
    for idx, (hname, hval) in enumerate(ctx.headers):
        if hname.lower() in SKIP_HEADER_INJECTION or hname.lower() == "host":
            continue
        new_headers = copy_headers(ctx.headers)
        new_headers[idx][1] = PAYLOAD
        out.append(_mk(ctx, "observed", "header", f"header:{hname}", hval,
                       ["header"] + value_tags(hname, hval),
                       _tmpl(ctx, headers=new_headers), synthetic=False))
    return out


def _host_header_points(ctx: RequestContext) -> list[Point]:
    for idx, (hname, hval) in enumerate(ctx.headers):
        if hname.lower() == "host":
            new_headers = copy_headers(ctx.headers)
            new_headers[idx][1] = PAYLOAD
            return [_mk(ctx, "observed", "host_header", "header:Host", hval,
                        ["host_header"], _tmpl(ctx, headers=new_headers), synthetic=False)]
    return []


def _header_added_points(ctx: RequestContext, names: list[str]) -> list[Point]:
    existing = {k.lower() for k, _ in ctx.headers}
    out: list[Point] = []
    for name in names:
        if not name or name.lower() in existing:
            continue
        new_headers = copy_headers(ctx.headers) + [[name, PAYLOAD]]
        out.append(_mk(ctx, "header_added", "header_added", f"header:{name}", None,
                       ["header_added"], _tmpl(ctx, headers=new_headers), synthetic=True))
    return out


# ---------------------------------------------------------------------------
# cookies
# ---------------------------------------------------------------------------

def _cookie_points(ctx: RequestContext) -> list[Point]:
    out: list[Point] = []
    for hidx, (hname, hval) in enumerate(ctx.headers):
        if hname.lower() != "cookie":
            continue
        parts = [p.strip() for p in hval.split(";")]
        for pidx, part in enumerate(parts):
            if not part or "=" not in part:
                continue
            cname, _, cval = part.partition("=")
            cname = cname.strip()
            new_parts = list(parts)
            new_parts[pidx] = f"{cname}={PAYLOAD}"
            new_headers = copy_headers(ctx.headers)
            new_headers[hidx][1] = "; ".join(new_parts)
            tags = ["cookie"] + value_tags(cname, cval)
            if cname.lower().startswith(("__cf", "cf_", "_cf")):
                tags.append("infra_cookie")
            out.append(_mk(ctx, "observed", "cookie", f"cookie:{cname}", cval,
                           tags, _tmpl(ctx, headers=new_headers), synthetic=False))
    return out


# ---------------------------------------------------------------------------
# form / multipart
# ---------------------------------------------------------------------------

def _form_points(ctx: RequestContext) -> list[Point]:
    ct = (ctx.content_type or "").lower()
    if "application/x-www-form-urlencoded" not in ct or not ctx.body:
        return []
    items = ctx.body.split("&")
    counts: dict[str, int] = {}
    out: list[Point] = []
    for idx, item in enumerate(items):
        if "=" not in item:
            continue
        kraw, _, vraw = item.partition("=")
        name = unquote_plus(kraw)
        n = counts.get(name, 0)
        counts[name] = n + 1
        label = name if n == 0 else f"{name}[{n}]"
        new_items = list(items)
        new_items[idx] = f"{kraw}={PAYLOAD}"
        val = unquote_plus(vraw)
        out.append(_mk(ctx, "observed", "post_form", f"form:{label}", val,
                       ["form"] + value_tags(name, val),
                       _tmpl(ctx, body="&".join(new_items)), synthetic=False))
    return out


def _multipart_points(ctx: RequestContext) -> list[Point]:
    ct = (ctx.content_type or "").lower()
    if "multipart/form-data" not in ct or not ctx.body:
        return []
    boundary = mp.get_boundary(ctx.content_type)
    if not boundary:
        return []
    parts = mp.parse_multipart(ctx.body, boundary)
    out: list[Point] = []
    for idx, part in enumerate(parts):
        name = part.name
        if name is None:
            continue
        filename = part.filename
        if filename is not None:
            new_parts = copy.deepcopy(parts)
            mp.replace_filename(new_parts[idx], PAYLOAD)
            new_body = mp.serialize_multipart(new_parts, boundary)
            out.append(_mk(ctx, "observed", "multipart_filename",
                           f"multipart:{name}.filename", filename,
                           ["multipart", "multipart_filename"] + value_tags(name, filename),
                           _tmpl(ctx, body=new_body), synthetic=False))
        else:
            new_parts = copy.deepcopy(parts)
            new_parts[idx].content = PAYLOAD
            new_body = mp.serialize_multipart(new_parts, boundary)
            out.append(_mk(ctx, "observed", "multipart", f"multipart:{name}", part.content,
                           ["multipart"] + value_tags(name, part.content),
                           _tmpl(ctx, body=new_body), synthetic=False))
    return out


# ---------------------------------------------------------------------------
# JSON value / key points
# ---------------------------------------------------------------------------

def _is_json(ctx: RequestContext) -> bool:
    ct = (ctx.content_type or "").lower()
    if "json" in ct:
        return True
    if not ct and ctx.body and ctx.body.lstrip().startswith(("{", "[")):
        return True
    return False


def _is_xml(ctx: RequestContext) -> bool:
    ct = (ctx.content_type or "").lower()
    if "xml" in ct:
        return True
    if not ct and ctx.body and ctx.body.lstrip().startswith("<"):
        return True
    return False


def json_path_str(path) -> str:
    out = ""
    for p in path:
        if isinstance(p, int):
            out += f"[{p}]"
        else:
            out += ("." if out else "") + str(p)
    return out


def _scalar_to_str(v) -> str | None:
    if v is None:
        return None
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def iter_json_scalars(obj, path=()):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from iter_json_scalars(v, path + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from iter_json_scalars(v, path + (i,))
    else:
        yield path, obj


def iter_json_keys(obj, path=()):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield path + (k,)
            yield from iter_json_keys(v, path + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from iter_json_keys(v, path + (i,))


def _json_set(obj, path, value) -> None:
    cur = obj
    for p in path[:-1]:
        cur = cur[p]
    cur[path[-1]] = value


def _json_rename(obj, path, new_key):
    def rec(cur, p):
        if len(p) == 1:
            return {(new_key if k == p[0] else k): v for k, v in cur.items()}
        key = p[0]
        if isinstance(cur, dict):
            new = dict(cur)
            new[key] = rec(cur[key], p[1:])
            return new
        if isinstance(cur, list):
            new = list(cur)
            new[key] = rec(cur[key], p[1:])
            return new
        return cur
    return rec(obj, tuple(path))


def _json_points(ctx: RequestContext) -> list[Point]:
    if not ctx.body:
        return []
    try:
        obj = json.loads(ctx.body)
    except ValueError:
        return []
    out: list[Point] = []

    for path, val in iter_json_scalars(obj):
        if not path:
            continue
        new_obj = copy.deepcopy(obj)
        _json_set(new_obj, path, PAYLOAD)
        body = json.dumps(new_obj, ensure_ascii=False, separators=(",", ":"))
        leaf = path[-1] if isinstance(path[-1], str) else ""
        val_s = _scalar_to_str(val)
        out.append(_mk(ctx, "observed", "json_value", f"json:{json_path_str(path)}",
                       val_s, ["json"] + value_tags(leaf, val_s),
                       _tmpl(ctx, body=body), synthetic=False))

    for path in iter_json_keys(obj):
        new_obj = _json_rename(copy.deepcopy(obj), path, PAYLOAD)
        body = json.dumps(new_obj, ensure_ascii=False, separators=(",", ":"))
        out.append(_mk(ctx, "observed", "json_key", f"jsonkey:{json_path_str(path)}",
                       str(path[-1]), ["json_key"],
                       _tmpl(ctx, body=body), synthetic=False))

    return out


# ---------------------------------------------------------------------------
# XML points
# ---------------------------------------------------------------------------

def _local_tag(tag) -> str:
    if isinstance(tag, str):
        return tag.split("}")[-1]
    return str(tag)


def _xml_walk(root):
    items = []

    def rec(el, indices, labels):
        items.append((indices, "/".join(labels), el))
        for i, child in enumerate(el):
            rec(child, indices + (i,), labels + [f"{_local_tag(child.tag)}[{i}]"])

    rec(root, (), [_local_tag(root.tag)])
    return items


def _xml_get(root, indices):
    cur = root
    for i in indices:
        cur = cur[i]
    return cur


def _xml_points(ctx: RequestContext) -> list[Point]:
    if not ctx.body:
        return []
    try:
        root = ET.fromstring(ctx.body)
    except ET.ParseError:
        return []
    out: list[Point] = []
    for indices, label, el in _xml_walk(root):
        if el.text and el.text.strip():
            new_root = copy.deepcopy(root)
            _xml_get(new_root, indices).text = PAYLOAD
            body = ET.tostring(new_root, encoding="unicode")
            val = el.text.strip()
            out.append(_mk(ctx, "observed", "xml_text", f"xml:/{label}", val,
                           ["xml"] + value_tags(_local_tag(el.tag), val),
                           _tmpl(ctx, body=body), synthetic=False))
        for attr, aval in el.attrib.items():
            new_root = copy.deepcopy(root)
            _xml_get(new_root, indices).attrib[attr] = PAYLOAD
            body = ET.tostring(new_root, encoding="unicode")
            out.append(_mk(ctx, "observed", "xml_attr", f"xml:/{label}@{attr}", aval,
                           ["xml", "xml_attr"] + value_tags(attr, aval),
                           _tmpl(ctx, body=body), synthetic=False))
    return out


# ---------------------------------------------------------------------------
# GraphQL points
# ---------------------------------------------------------------------------

def _find_matching_paren(s: str, open_idx: int) -> int:
    depth = 0
    in_str = None
    i = open_idx
    while i < len(s):
        ch = s[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        else:
            if ch in ('"', "'"):
                in_str = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return -1


def _split_top_level_spans(s: str):
    spans = []
    start = 0
    depth = 0
    in_str = None
    i = 0
    while i < len(s):
        ch = s[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        else:
            if ch in ('"', "'"):
                in_str = ch
            elif ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif ch == "," and depth == 0:
                spans.append((s[start:i], start, i))
                start = i + 1
        i += 1
    spans.append((s[start:], start, len(s)))
    return spans


def _literal_arg(value: str) -> bool:
    v = value.strip()
    if not v:
        return False
    if v.startswith("$"):
        return False
    if v[0] in ('"', "'"):
        return True
    if re.fullmatch(r"-?\d+(\.\d+)?", v):
        return True
    if v in ("true", "false", "null"):
        return True
    if re.fullmatch(r"[A-Za-z_]\w*", v):
        return True
    return False


def _graphql_inline_args(query: str):
    """Yield (abs_start, abs_end, field, argname, original_value)."""
    results = []
    i = 0
    in_str = None
    while i < len(query):
        ch = query[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            i += 1
            continue
        if ch == "(":
            close = _find_matching_paren(query, i)
            if close == -1:
                break
            inner = query[i + 1:close]
            spans = _split_top_level_spans(inner)
            # variable definitions: an item starting with '$' means this is a
            # `query Foo($x: Type)` signature, not an argument list.
            if any(item.strip().startswith("$") for item, _, _ in spans):
                i = close + 1
                continue
            field_match = re.search(r"([A-Za-z_]\w*)\s*$", query[:i])
            field = field_match.group(1) if field_match else "?"
            for item, a, b in spans:
                if ":" not in item:
                    continue
                colon = item.index(":")
                after = item[colon + 1:]
                val = after.strip()
                if not _literal_arg(val):
                    continue
                vstart = colon + 1 + (len(after) - len(after.lstrip()))
                vend = vstart + len(val)
                abs_start = i + 1 + a + vstart
                abs_end = i + 1 + a + vend
                results.append((abs_start, abs_end, field, item[:colon].strip(), val))
            i = close + 1
            continue
        i += 1
    return results


def _graphql_points(ctx: RequestContext) -> list[Point]:
    if not ctx.body:
        return []
    try:
        obj = json.loads(ctx.body)
    except ValueError:
        return []
    if not isinstance(obj, dict) or not isinstance(obj.get("query"), str):
        return []
    out: list[Point] = []

    variables = obj.get("variables")
    if isinstance(variables, dict):
        for path, val in iter_json_scalars(variables):
            if not path:
                continue
            new_obj = copy.deepcopy(obj)
            _json_set(new_obj, ("variables",) + path, PAYLOAD)
            body = json.dumps(new_obj, ensure_ascii=False, separators=(",", ":"))
            val_s = _scalar_to_str(val)
            out.append(_mk(ctx, "observed", "graphql_var",
                           f"graphql:variables.{json_path_str(path)}", val_s,
                           ["graphql"] + value_tags(str(path[-1]), val_s),
                           _tmpl(ctx, body=body), synthetic=False))

    q = obj["query"]
    for abs_start, abs_end, field, arg, val in _graphql_inline_args(q):
        new_q = q[:abs_start] + PAYLOAD + q[abs_end:]
        new_obj = copy.deepcopy(obj)
        new_obj["query"] = new_q
        body = json.dumps(new_obj, ensure_ascii=False, separators=(",", ":"))
        orig = val.strip()
        if orig and orig[0] in ('"', "'") and orig[-1] == orig[0]:
            orig = orig[1:-1]
        out.append(_mk(ctx, "observed", "graphql_arg", f"graphql:{field}.{arg}", orig,
                       ["graphql"] + value_tags(arg, orig),
                       _tmpl(ctx, body=body), synthetic=False))
    return out


# ---------------------------------------------------------------------------
# extra params (custom_param / wordlist)
# ---------------------------------------------------------------------------

def _existing_query_names(ctx: RequestContext) -> set[str]:
    q = urlsplit(ctx.url).query
    return {unquote_plus(p.partition("=")[0]) for p in q.split("&") if p}


def _existing_body_names(ctx: RequestContext) -> set[str]:
    ct = (ctx.content_type or "").lower()
    body = ctx.body
    if not body:
        return set()
    names: set[str] = set()
    if "json" in ct:
        try:
            obj = json.loads(body)
            if isinstance(obj, dict):
                names |= set(obj.keys())
        except ValueError:
            pass
    elif "application/x-www-form-urlencoded" in ct:
        for item in body.split("&"):
            if item:
                names.add(unquote_plus(item.partition("=")[0]))
    elif "multipart/form-data" in ct:
        boundary = mp.get_boundary(ctx.content_type)
        if boundary:
            for part in mp.parse_multipart(body, boundary):
                if part.name:
                    names.add(part.name)
    elif "xml" in ct:
        try:
            root = ET.fromstring(body)
            names |= {_local_tag(c.tag) for c in root}
        except ET.ParseError:
            pass
    return names


def _synthesized_body(name: str, encoding: str) -> str | None:
    if encoding == "json":
        return json.dumps({name: PAYLOAD}, separators=(",", ":"))
    if encoding == "form":
        return f"{quote_plus(name)}={PAYLOAD}"
    if encoding == "multipart":
        part = mp.Part(
            headers=[["Content-Disposition", f'form-data; name="{name}"']],
            content=PAYLOAD,
        )
        return mp.serialize_multipart([part], MULTIPART_BOUNDARY)
    if encoding == "xml":
        if not re.fullmatch(r"[A-Za-z_][\w.\-]*", name):
            return None
        return f"<request><{name}>{PAYLOAD}</{name}></request>"
    return None


def _add_extra_param_to_existing_body(ctx: RequestContext, name: str):
    """Returns (position, param_path, body) or None if the body shape can't take it."""
    ct = (ctx.content_type or "").lower()
    body = ctx.body
    if not body:
        return None
    if "json" in ct:
        try:
            obj = json.loads(body)
        except ValueError:
            return None
        if not isinstance(obj, dict):
            return None
        if name in obj:
            return None
        new_obj = copy.deepcopy(obj)
        new_obj[name] = PAYLOAD
        return ("json_value", f"json:{name}",
                json.dumps(new_obj, ensure_ascii=False, separators=(",", ":")))
    if "application/x-www-form-urlencoded" in ct:
        if name in _existing_body_names(ctx):
            return None
        new_body = body + ("&" if body else "") + f"{quote_plus(name)}={PAYLOAD}"
        return ("post_form", f"form:{name}", new_body)
    if "multipart/form-data" in ct:
        boundary = mp.get_boundary(ctx.content_type)
        if not boundary or name in _existing_body_names(ctx):
            return None
        parts = mp.parse_multipart(body, boundary)
        parts.append(mp.Part(
            headers=[["Content-Disposition", f'form-data; name="{name}"']],
            content=PAYLOAD,
        ))
        return ("multipart", f"multipart:{name}", mp.serialize_multipart(parts, boundary))
    if "xml" in ct:
        if not re.fullmatch(r"[A-Za-z_][\w.\-]*", name) or name in _existing_body_names(ctx):
            return None
        try:
            root = ET.fromstring(body)
        except ET.ParseError:
            return None
        child = ET.SubElement(root, name)
        child.text = PAYLOAD
        return ("xml_text", f"xml:/{_local_tag(root.tag)}/{name}",
                ET.tostring(root, encoding="unicode"))
    return None


def _extra_param_points(ctx: RequestContext, names: list[str], origin: str) -> list[Point]:
    seen: set[str] = set()
    uniq: list[str] = []
    for n in names:
        n = (n or "").strip()
        if n and n not in seen:
            seen.add(n)
            uniq.append(n)

    out: list[Point] = []
    existing_q = _existing_query_names(ctx)
    qparts = urlsplit(ctx.url)

    for name in uniq:
        # query instance
        if name not in existing_q:
            qn = quote_plus(name)
            new_query = (qparts.query + "&" if qparts.query else "") + f"{qn}={PAYLOAD}"
            new_url = urlunsplit(qparts._replace(query=new_query))
            out.append(_mk(ctx, origin, "query", name, None,
                           [origin, "extra_param"],
                           _tmpl(ctx, url=new_url), synthetic=True))

        # request body instance
        if ctx.body:
            res = _add_extra_param_to_existing_body(ctx, name)
            if res:
                position, param_path, new_body = res
                out.append(_mk(ctx, origin, position, param_path, None,
                               [origin, "extra_param"],
                               _tmpl(ctx, body=new_body), synthetic=True))
        elif ctx.method.upper() in STATE_CHANGING_METHODS:
            # body-less state-changing request: synthesize a body in each content type
            for encoding, (position, prefix) in ENC_META.items():
                body = _synthesized_body(name, encoding)
                if body is None:
                    continue
                headers = copy_headers(ctx.headers)
                header_set(headers, "Content-Type", ENC_CT[encoding])
                out.append(_mk(ctx, origin, position, f"{prefix}:{name}", None,
                               [origin, "extra_param", "synthesized_body"],
                               _tmpl(ctx, headers=headers, body=body), synthetic=True))
    return out


# ---------------------------------------------------------------------------
# synthetic variants
# ---------------------------------------------------------------------------

def _top_level_fields(ctx: RequestContext):
    """Extract top-level scalar fields for variant re-encoding.

    Returns (kind, [(name, value_str)]) where kind is json|form|multipart|xml.
    """
    ct = (ctx.content_type or "").lower()
    body = ctx.body
    if not body:
        return None, []

    if "json" in ct:
        try:
            obj = json.loads(body)
        except ValueError:
            return None, []
        if not isinstance(obj, dict):
            return None, []
        fields = []
        for k, v in obj.items():
            if isinstance(v, (dict, list)) or v is None:
                continue
            fields.append((k, _scalar_to_str(v)))
        return "json", fields

    if "application/x-www-form-urlencoded" in ct:
        fields = []
        for item in body.split("&"):
            if not item:
                continue
            k, _, v = item.partition("=")
            fields.append((unquote_plus(k), unquote_plus(v)))
        return "form", fields

    if "multipart/form-data" in ct:
        boundary = mp.get_boundary(ctx.content_type)
        if not boundary:
            return None, []
        fields = []
        for part in mp.parse_multipart(body, boundary):
            if part.name is not None and part.filename is None:
                fields.append((part.name, part.content))
        return "multipart", fields

    if "xml" in ct:
        try:
            root = ET.fromstring(body)
        except ET.ParseError:
            return None, []
        fields = []
        for child in root:
            if len(list(child)) == 0 and child.text is not None:
                fields.append((_local_tag(child.tag), child.text))
        return "xml", fields

    return None, []


def _encode_fields(fields: list[tuple[str, str]], placeholder_idx: int, encoding: str) -> str:
    if encoding == "json":
        obj = {}
        for i, (k, v) in enumerate(fields):
            obj[k] = PAYLOAD if i == placeholder_idx else v
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    if encoding == "form":
        parts = []
        for i, (k, v) in enumerate(fields):
            val = PAYLOAD if i == placeholder_idx else quote_plus(v)
            parts.append(f"{quote_plus(k)}={val}")
        return "&".join(parts)
    if encoding == "multipart":
        parts = []
        for i, (k, v) in enumerate(fields):
            content = PAYLOAD if i == placeholder_idx else v
            parts.append(mp.Part(
                headers=[["Content-Disposition", f'form-data; name="{k}"']],
                content=content,
            ))
        return mp.serialize_multipart(parts, MULTIPART_BOUNDARY)
    if encoding == "xml":
        root = ET.Element("request")
        for i, (k, v) in enumerate(fields):
            tag = k if re.fullmatch(r"[A-Za-z_][\w.\-]*", k) else "param"
            child = ET.SubElement(root, tag)
            child.text = PAYLOAD if i == placeholder_idx else v
        return ET.tostring(root, encoding="unicode")
    raise ValueError(f"unknown encoding {encoding}")


def _content_type_variant_points(ctx: RequestContext) -> list[Point]:
    kind, fields = _top_level_fields(ctx)
    if not kind or not fields:
        return []
    out: list[Point] = []
    for encoding in ("json", "form", "multipart", "xml"):
        if encoding == kind:
            continue
        for i, (name, val) in enumerate(fields):
            body = _encode_fields(fields, i, encoding)
            headers = copy_headers(ctx.headers)
            header_set(headers, "Content-Type", ENC_CT[encoding])
            position, prefix = ENC_META[encoding]
            out.append(_mk(ctx, "variant", position, f"{prefix}:{name}", val,
                           ["variant", "content_type_reencode"],
                           _tmpl(ctx, headers=headers, body=body), synthetic=True))
    return out


def _query_field_list(ctx: RequestContext) -> list[tuple[str, str]]:
    q = urlsplit(ctx.url).query
    fields: list[tuple[str, str]] = []
    for item in q.split("&"):
        if not item:
            continue
        k, _, v = item.partition("=")
        fields.append((unquote_plus(k), unquote_plus(v)))
    return fields


def _method_variant_points(ctx: RequestContext) -> list[Point]:
    out: list[Point] = []
    method = ctx.method.upper()

    if method == "GET":
        qfields = _query_field_list(ctx)
        if not qfields:
            return []
        for target_method in BODY_METHODS:
            for encoding in ("json", "form", "multipart", "xml"):
                for i, (name, val) in enumerate(qfields):
                    body = _encode_fields(qfields, i, encoding)
                    headers = copy_headers(ctx.headers)
                    header_set(headers, "Content-Type", ENC_CT[encoding])
                    position, prefix = ENC_META[encoding]
                    out.append(_mk(ctx, "variant", position, f"{prefix}:{name}", val,
                                   ["variant", "method_variant"],
                                   _tmpl(ctx, method=target_method, headers=headers, body=body),
                                   synthetic=True))
        return out

    if method in BODY_METHODS:
        kind, fields = _top_level_fields(ctx)
        if not fields:
            return []
        # GET variant: body fields moved to the query string
        qparts = urlsplit(ctx.url)
        base_pairs = qparts.query.split("&") if qparts.query else []
        for i, (name, val) in enumerate(fields):
            pairs = list(base_pairs)
            for j, (k, v) in enumerate(fields):
                pairs.append(f"{quote_plus(k)}={PAYLOAD if j == i else quote_plus(v)}")
            new_url = urlunsplit(qparts._replace(query="&".join(pairs)))
            out.append(_mk(ctx, "variant", "query", name, val,
                           ["variant", "method_variant"],
                           _tmpl(ctx, method="GET", url=new_url, body=None, _keep_body=False),
                           synthetic=True))
        # sibling body-method variants — same body, different method (full fidelity)
        for target_method in BODY_METHODS:
            if target_method == method:
                continue
            ctx2 = RequestContext(
                id=ctx.id, source=ctx.source, method=target_method, url=ctx.url,
                headers=copy_headers(ctx.headers), body=ctx.body,
                content_type=ctx.content_type,
            )
            child_pts = []
            child_pts += _form_points(ctx2)
            child_pts += _multipart_points(ctx2)
            child_pts += _json_points(ctx2)
            child_pts += _graphql_points(ctx2)
            child_pts += _xml_points(ctx2)
            for p in child_pts:
                p.origin = "variant"
                p.synthetic = True
                p.tags = list(p.tags) + ["variant", "method_variant"]
                out.append(p)
    return out


# ---------------------------------------------------------------------------
# top-level entry
# ---------------------------------------------------------------------------

def _param_leaf(param_path: str) -> str:
    """Extract the leaf parameter name from a point's param_path."""
    x = param_path.rsplit(":", 1)[-1]
    x = x.rsplit(".", 1)[-1]
    x = re.sub(r"\[\d+\]", "", x)
    x = x.split("@")[0]
    return x


def _is_excluded(point: Point, excluded: set[str]) -> bool:
    if point.position in ("path_segment", "host_header", "header_added"):
        return False
    return _param_leaf(point.param_path).lower() in excluded


def build_points(ctx: RequestContext, opts: PointOptions) -> list[Point]:
    points: list[Point] = []
    points += _query_points(ctx)
    points += _path_points(ctx)
    points += _header_points(ctx)
    points += _host_header_points(ctx)
    points += _header_added_points(ctx, opts.add_headers)
    points += _cookie_points(ctx)
    points += _form_points(ctx)
    points += _multipart_points(ctx)

    if _is_json(ctx):
        points += _json_points(ctx)
        points += _graphql_points(ctx)
    elif _is_xml(ctx):
        points += _xml_points(ctx)

    if opts.enable_variants:
        points += _content_type_variant_points(ctx)
        points += _method_variant_points(ctx)

    if opts.custom_params:
        points += _extra_param_points(ctx, opts.custom_params, "custom_param")
    if opts.wordlist:
        points += _extra_param_points(ctx, opts.wordlist, "wordlist")

    points = _dedupe(points)
    if opts.exclude_params:
        excluded = {e.strip().lower() for e in opts.exclude_params if e.strip()}
        points = [p for p in points if not _is_excluded(p, excluded)]
    return points


def _dedupe(points: list[Point]) -> list[Point]:
    seen: set = set()
    out: list[Point] = []
    for p in points:
        t = p.template
        sig = (
            p.position, p.param_path, t.method, t.url,
            tuple((k, v) for k, v in t.headers), t.body,
        )
        if sig in seen:
            continue
        seen.add(sig)
        out.append(p)
    return out
