"""Data model for SQLIRecon.

RequestContext: one captured (or URL-list-derived) request.
Template:       the full request with exactly one {{PAYLOAD}} placeholder.
Point:          one injection point + the template that reaches it.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

PAYLOAD = "{{PAYLOAD}}"


@dataclass
class RequestContext:
    id: str = ""
    source: str = ""               # url_list | burp_sitemap
    method: str = "GET"
    url: str = ""
    headers: list[list[str]] = field(default_factory=list)
    body: str | None = None
    content_type: str | None = None
    response_status: int | None = None
    response_headers: list[list[str]] = field(default_factory=list)
    response_body: str | None = None


@dataclass
class Template:
    method: str
    url: str
    headers: list[list[str]] = field(default_factory=list)
    body: str | None = None


@dataclass
class Point:
    id: str
    request_id: str
    origin: str          # observed | variant | custom_param | wordlist | header_added
    position: str
    param_path: str
    original_value: str | None
    tags: list[str]
    synthetic: bool
    template: Template

    def to_dict(self) -> dict:
        return asdict(self)
