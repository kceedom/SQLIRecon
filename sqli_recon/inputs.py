"""Phase 1 inputs: Burp sitemap XML export and flat URL lists."""
from __future__ import annotations

import base64
import xml.etree.ElementTree as ET
from pathlib import Path

from .models import RequestContext


def _xml_text(el: ET.Element | None) -> str:
    if el is None or el.text is None:
        return ""
    text = el.text
    if el.get("base64") == "true":
        try:
            return base64.b64decode(text).decode("utf-8", errors="replace")
        except Exception:
            return ""
    return text


def _split_head_body(raw: str) -> tuple[str, str | None]:
    if "\r\n\r\n" in raw:
        head, _, body = raw.partition("\r\n\r\n")
    elif "\n\n" in raw:
        head, _, body = raw.partition("\n\n")
    else:
        head, body = raw, None
    return head, (body if body else None)


def parse_raw_request(raw: str) -> tuple[str | None, list[list[str]], str | None, str | None]:
    """Returns (method, headers, body, request_target)."""
    head, body = _split_head_body(raw)
    lines = head.replace("\r\n", "\n").split("\n")
    request_line = lines[0] if lines else ""
    bits = request_line.split(" ")
    method = bits[0].upper() if bits and bits[0] else None
    target = bits[1] if len(bits) > 1 else None
    headers: list[list[str]] = []
    for line in lines[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            headers.append([k.strip(), v.strip()])
    return method, headers, body, target


def parse_raw_response(raw: str) -> tuple[int | None, list[list[str]], str | None]:
    head, body = _split_head_body(raw)
    lines = head.replace("\r\n", "\n").split("\n")
    status = None
    if lines and lines[0].startswith("HTTP/"):
        bits = lines[0].split(" ")
        if len(bits) > 1 and bits[1].isdigit():
            status = int(bits[1])
    headers: list[list[str]] = []
    for line in lines[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            headers.append([k.strip(), v.strip()])
    return status, headers, body


def _content_type(headers: list[list[str]]) -> str | None:
    for k, v in headers:
        if k.lower() == "content-type":
            return v
    return None


def parse_burp_sitemap(path: str | Path) -> list[RequestContext]:
    tree = ET.parse(str(path))
    root = tree.getroot()
    contexts: list[RequestContext] = []

    for item in root.findall(".//item"):
        url = _xml_text(item.find("url")).strip()
        method_el = _xml_text(item.find("method")).strip().upper()
        raw_req = _xml_text(item.find("request"))
        raw_resp = _xml_text(item.find("response"))

        method = None
        headers: list[list[str]] = []
        body: str | None = None
        target = None
        if raw_req:
            method, headers, body, target = parse_raw_request(raw_req)

        if not url and target:
            host = next((v for k, v in headers if k.lower() == "host"), "")
            if target.startswith("http://") or target.startswith("https://"):
                url = target
            elif host:
                url = f"http://{host}{target if target.startswith('/') else '/' + target}"
        if not url:
            continue

        method = (method or method_el or "GET").upper()

        resp_status = None
        resp_headers: list[list[str]] = []
        resp_body: str | None = None
        if raw_resp:
            resp_status, resp_headers, resp_body = parse_raw_response(raw_resp)
        if resp_status is None:
            st = _xml_text(item.find("status")).strip()
            if st.isdigit():
                resp_status = int(st)

        contexts.append(RequestContext(
            source="burp_sitemap",
            method=method,
            url=url,
            headers=headers,
            body=body,
            content_type=_content_type(headers),
            response_status=resp_status,
            response_headers=resp_headers,
            response_body=resp_body,
        ))
    return contexts


def load_url_list(path: str | Path) -> list[RequestContext]:
    contexts: list[RequestContext] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            url = line.strip()
            if not url or url.startswith("#"):
                continue
            contexts.append(RequestContext(source="url_list", method="GET", url=url))
    return contexts
