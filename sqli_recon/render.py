"""Substitute {{PAYLOAD}} into a Template with position-appropriate escaping."""
from __future__ import annotations

import json
from urllib.parse import quote, quote_plus
from xml.sax.saxutils import escape as _xml_escape

from .models import PAYLOAD, Template


def render_payload(payload: str, position: str) -> str:
    if position in ("query", "path_segment"):
        return quote(payload, safe="")
    if position == "post_form":
        return quote_plus(payload, safe="")
    if position in ("json_value", "json_key", "graphql_var", "graphql_arg"):
        return json.dumps(payload)[1:-1]
    if position == "xml_text":
        return _xml_escape(payload)
    if position == "xml_attr":
        return _xml_escape(payload, {'"': "&quot;", "'": "&apos;"})
    if position in ("header", "header_added", "host_header"):
        return payload.replace("\r", "").replace("\n", "")
    # cookie, multipart, multipart_filename: raw
    return payload


def render_template(template: Template, payload: str, position: str) -> Template:
    # NoSQL / JSON-operator payloads ("{\"$ne\":null}") replace the whole quoted
    # JSON value with a raw JSON literal instead of an escaped string.
    if position in ("json_value", "graphql_var") and _is_json_literal(payload):
        quoted = '"' + PAYLOAD + '"'
        if template.body is not None and quoted in template.body:
            literal = json.dumps(json.loads(payload), separators=(",", ":"))
            return Template(
                method=template.method,
                url=template.url,
                headers=[[k, v] for k, v in template.headers],
                body=template.body.replace(quoted, literal),
            )

    rendered = render_payload(payload, position)
    return Template(
        method=template.method,
        url=template.url.replace(PAYLOAD, rendered),
        headers=[[k, v.replace(PAYLOAD, rendered)] for k, v in template.headers],
        body=template.body.replace(PAYLOAD, rendered) if template.body is not None else None,
    )


def _is_json_literal(s: str) -> bool:
    s = s.strip()
    if not s or s[0] not in "[{":
        return False
    try:
        json.loads(s)
        return True
    except Exception:
        return False
