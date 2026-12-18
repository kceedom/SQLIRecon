"""Minimal multipart/form-data parse + serialize (text-level).

Only needs to be faithful enough to rebuild a template with one field or
filename swapped for {{PAYLOAD}}.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class Part:
    headers: list[list[str]] = field(default_factory=list)
    content: str = ""

    def header_first(self, name: str) -> str | None:
        ln = name.lower()
        for k, v in self.headers:
            if k.lower() == ln:
                return v
        return None

    def set_header(self, name: str, value: str) -> None:
        ln = name.lower()
        for pair in self.headers:
            if pair[0].lower() == ln:
                pair[1] = value
                return
        self.headers.append([name, value])

    @property
    def name(self) -> str | None:
        cd = self.header_first("content-disposition") or ""
        m = re.search(r'(?:^|;)\s*name="([^"]*)"', cd)
        if m:
            return m.group(1)
        m = re.search(r"(?:^|;)\s*name=([^;\s]+)", cd)
        return m.group(1) if m else None

    @property
    def filename(self) -> str | None:
        cd = self.header_first("content-disposition") or ""
        m = re.search(r'(?:^|;)\s*filename="([^"]*)"', cd)
        if m:
            return m.group(1)
        m = re.search(r"(?:^|;)\s*filename=([^;\s]+)", cd)
        return m.group(1) if m else None


def get_boundary(content_type: str | None) -> str | None:
    if not content_type:
        return None
    m = re.search(r'boundary\s*=\s*(?:"([^"]+)"|([^;\s]+))', content_type, re.I)
    if not m:
        return None
    return m.group(1) or m.group(2)


def _strip_leading_newline(chunk: str) -> str:
    if chunk.startswith("\r\n"):
        return chunk[2:]
    if chunk.startswith("\n"):
        return chunk[1:]
    return chunk


def _strip_trailing_newline(chunk: str) -> str:
    if chunk.endswith("\r\n"):
        return chunk[:-2]
    if chunk.endswith("\n"):
        return chunk[:-1]
    return chunk


def parse_multipart(body: str, boundary: str) -> list[Part]:
    delim = "--" + boundary
    chunks = body.split(delim)
    parts: list[Part] = []
    for chunk in chunks[1:]:
        if chunk.startswith("--"):
            break  # closing delimiter --boundary--
        chunk = _strip_leading_newline(chunk)
        chunk = _strip_trailing_newline(chunk)
        if not chunk:
            continue
        if "\r\n\r\n" in chunk:
            head, _, content = chunk.partition("\r\n\r\n")
        elif "\n\n" in chunk:
            head, _, content = chunk.partition("\n\n")
        else:
            head, content = chunk, ""
        headers: list[list[str]] = []
        for line in head.replace("\r\n", "\n").split("\n"):
            if ":" in line:
                k, _, v = line.partition(":")
                headers.append([k.strip(), v.strip()])
        parts.append(Part(headers=headers, content=content))
    return parts


def serialize_multipart(parts: list[Part], boundary: str) -> str:
    lines: list[str] = []
    for p in parts:
        lines.append("--" + boundary)
        for k, v in p.headers:
            lines.append(f"{k}: {v}")
        lines.append("")
        lines.append(p.content)
    lines.append("--" + boundary + "--")
    lines.append("")
    return "\r\n".join(lines)


def replace_filename(part: Part, new_filename: str) -> None:
    cd = part.header_first("content-disposition")
    if cd is None:
        return
    new_cd = re.sub(r'filename="[^"]*"', f'filename="{new_filename}"', cd, count=1)
    if new_cd == cd:
        new_cd = re.sub(r"filename=[^;\s]+", f'filename="{new_filename}"', cd, count=1)
    part.set_header("content-disposition", new_cd)
