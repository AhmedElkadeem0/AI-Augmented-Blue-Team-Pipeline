"""Lab web application firewall: a reverse proxy that enforces the virtual patches Blue deploys.

    BLUE_WAF_RULES=out/waf_rules.json BLUE_WAF_UPSTREAM=http://127.0.0.1:8490 uvicorn blue.waf:app --port 8480

It is a real enforcement point, so a re-test through it proves something. It is not a general WAF: it blocks only the
kind of attack that was found, on the path where it was found.
"""
import html
import json
import os
import re
from pathlib import Path
from posixpath import normpath
from urllib.parse import parse_qsl, unquote, unquote_plus

import httpx
from starlette.applications import Starlette
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

MARK = "X-Blue-WAF"
MAX_BODY = 1_000_000
HOP = {"host", "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
       "content-length", "accept-encoding"}
# What each weakness looks like once decoded. Applied only to paths where Red proved that weakness.
SIGNATURES = {name: [re.compile(p, re.S) for p in patterns] for name, patterns in {
    "CWE-89": [r"\bunion\b.{0,60}\bselect\b", r"['\")]\s*(or|and)\b.{0,40}(=|<|>|\blike\b|\bis\b)", r"\b(or|and)\s+\d+\s*[=<>]\s*\d+",
               r"['\")]\s*(--|#|;)", r"\b(sleep|benchmark|pg_sleep|randomblob)\s*\(", r"\bwaitfor\s+delay\b", r";\s*(select|insert|update|delete|drop)\b"],
    "CWE-79": [r"<[a-z/!?]", r"['\"][^>]{0,80}\bon[a-z]{3,20}\s*=", r"javascript:"],
    "CWE-22": [r"\.\.[/\\]", r"^/(etc|proc|root|home)/", r"^[a-z]:\\"],
    "CWE-918": [r"\b(file|gopher|dict|ftp)://", r"https?://[^/]{0,200}@", r"https?://(localhost|127\.|0\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|\[|\d{6,}|0x)"],
    "CWE-78": [r"[;|&`\n]\s*[a-z/]", r"\$[({]"],
}.items()}


def decoded(value):
    """The value as an application might end up reading it: both with comments removed and with them as spaces."""
    text = str(value)
    for _ in range(4):
        step = html.unescape(unquote_plus(text))
        if step == text:
            break
        text = step
    text = text.replace("\0", "").lower()
    return {re.sub(r"\s+", " ", re.sub(r"/\*.*?\*/", gap, text, flags=re.S)) for gap in ("", " ")} | {text}


def matches(weakness, value):
    return any(p.search(form) for form in decoded(value) for p in SIGNATURES[weakness])


def shape(path):
    """One form for a path, however it is written. Numbers and UUIDs become *, so /orders/7 also covers /orders/8."""
    for _ in range(3):
        path = unquote(path)
    clean = normpath("/" + path.replace("\\", "/").lstrip("/")).lower()
    return re.sub(r"/(\d+|[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12})(?=/|$)", "/*", clean)


def leaves(value):
    if isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from leaves(v)
    elif isinstance(value, list):
        for v in value:
            yield from leaves(v)
    elif value is not None:
        yield str(value)


def inputs(query, content_type, body):
    """Every value a client controls in the query and body. A body that cannot be parsed is checked as plain text."""
    def pairs(text):
        found = {}
        for k, v in parse_qsl(text, keep_blank_values=True):
            found.setdefault(k, []).append(v)
        for k, values in found.items():      # repeated parameters are also checked joined, since some servers join them
            yield from (k, *values, ",".join(values))
    yield from pairs(query)
    text = body.decode("utf-8", "replace")
    if not text:
        return
    if "json" in content_type:
        try:
            yield from leaves(json.loads(text))
            return
        except (ValueError, RecursionError):
            pass
    elif "x-www-form-urlencoded" in content_type:
        yield from pairs(text)
        return
    yield text


def blocked_by(rules, path, values):
    here, values = shape(path), list(values)
    return next((r["id"] for r in rules if r["path"] == here and any(matches(r["weakness"], v) for v in values)), None)


class Rules:
    """Reads the rule file again when it changes. If a new file is unreadable the last good rules stay in force."""
    def __init__(self, path):
        self.path, self.seen, self.rules = Path(path), None, None

    def current(self):
        try:
            s = self.path.stat()
            now = (s.st_mtime_ns, s.st_ino, s.st_size)
            if now != self.seen:
                rules = json.loads(self.path.read_text())
                if any(r["weakness"] not in SIGNATURES or not (r["id"] and r["path"]) for r in rules):
                    raise ValueError("unknown rule")
                self.rules, self.seen = rules, now
        except (OSError, ValueError, KeyError, TypeError):
            pass
        return self.rules


def build(rules_path, upstream):
    rules = Rules(rules_path)

    async def handle(request):
        active = rules.current()
        if active is None:
            return JSONResponse({"detail": "WAF has no readable rules"}, 503)
        body = b""
        async for part in request.stream():
            body += part
            if len(body) > MAX_BODY:
                return JSONResponse({"detail": "request too large"}, 413)
        raw_path = request.scope["raw_path"].decode("latin-1").split("?")[0]
        if rule := blocked_by(active, raw_path, inputs(request.url.query, request.headers.get("content-type", ""), body)):
            return JSONResponse({"detail": "blocked by a virtual patch"}, 403, headers={MARK: rule})
        target = upstream.rstrip("/") + raw_path + (f"?{request.url.query}" if request.url.query else "")
        headers = [(k, v) for k, v in request.headers.items() if k.lower() not in HOP]
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=5) as client:
                r = await client.request(request.method, target, content=body, headers=headers)
        except httpx.HTTPError:
            return JSONResponse({"detail": "the application did not answer"}, 502)
        reply = Response(r.content, r.status_code)
        # The application must not be able to claim that the WAF blocked something.
        for k, v in r.headers.multi_items():
            if k.lower() not in HOP | {"content-encoding", MARK.lower()}:
                reply.headers.append(k, v) if k.lower() != "content-type" else reply.headers.__setitem__(k, v)
        return reply

    return Starlette(routes=[Route("/{path:path}", handle, methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])])


app = build(os.getenv("BLUE_WAF_RULES", "out/waf_rules.json"), os.getenv("BLUE_WAF_UPSTREAM", "http://127.0.0.1:8490"))
