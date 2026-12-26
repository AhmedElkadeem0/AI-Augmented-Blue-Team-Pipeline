"""M07-04: turn a verified Red finding into a virtual patch and prove by re-test that it works.

A patch counts as working only if Red's exploit succeeded before it, the WAF itself blocks the exploit and disguised
variants of it afterwards, and a normal request still gets through. Anything else is reported as not proven.
"""
import copy
import ipaddress
import json
import os
import re
import socket
from pathlib import Path
from urllib.parse import quote, urlsplit

import httpx

from .soar import LAB
from .waf import MARK, SIGNATURES, leaves, matches, shape

# Where a re-test may send an exploit. The last network is the one docker-compose.yml creates.
ALLOWED = [*LAB, ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("172.30.41.0/24")]
PLACES = ("query", "form", "json")


def targets():
    """BLUE_WAF_TARGETS="asset=http://host:port,..." says which WAF stands in front of which asset."""
    pairs = [p.split("=", 1) for p in os.getenv("BLUE_WAF_TARGETS", "").split(",") if p.strip()]
    if any(len(p) != 2 for p in pairs):
        raise ValueError("BLUE_WAF_TARGETS must look like asset=http://host:port")
    found = {name.strip(): url.strip() for name, url in pairs}
    for url in found.values():
        check_target(url)
    return found


def check_target(url):
    """Exploits are replayed only inside the lab. Every address the name resolves to must be in ALLOWED."""
    u = urlsplit(url)
    if u.scheme != "http" or not u.hostname or u.path not in ("", "/") or u.query or u.username:
        raise ValueError(f"{url} is not a plain http://host:port address")
    try:
        found = {ipaddress.ip_address(a[4][0]) for a in socket.getaddrinfo(u.hostname, u.port or 80, socket.AF_INET, socket.SOCK_STREAM)}
    except OSError:
        return      # not up yet; checked again before each use, and nothing can be sent to it now
    if not all(any(a in net for net in ALLOWED) for a in found):
        raise ValueError(f"{url} is outside the lab networks")


def steps_of(finding):
    return finding.get("chain_steps") or [{"cwe_id": finding["cwe_id"], "verified_poc": finding["verified_poc"]}]


def rules_for(finding):
    """One rule per step whose attack text a WAF can recognise. Returns (rules, reasons for the steps left out)."""
    rules, skipped = [], []
    for n, step in enumerate(steps_of(finding)):
        request, weakness = step["verified_poc"]["request"], step["cwe_id"]
        if weakness not in SIGNATURES:
            skipped.append(f"Step {n + 1}: {weakness} is not visible in the request, so it needs a code fix.")
        elif not any(matches(weakness, v) for place in PLACES for v in leaves(request.get(place))):
            skipped.append(f"Step {n + 1}: no {weakness} pattern was recognised in the query or body, so it needs a code fix.")
        else:
            rules.append({"id": f"{finding['finding_id']}-{n + 1}", "step": n, "path": shape(request["path"]), "weakness": weakness})
    return rules, skipped


def deploy(path, rules):
    """Replace the WAF's rule file in one move, so that it never reads half a file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(rules, indent=1))
    temporary.replace(path)


def change(value, how):
    if isinstance(value, dict):
        return {k: change(v, how) for k, v in value.items()}
    if isinstance(value, list):
        return [change(v, how) for v in value]
    return how(value) if isinstance(value, str) else value


def variants(request, weakness):
    """The same attack, disguised. Each must be blocked too, or the rule only remembers one string."""
    ways = {"mixed case": lambda v: "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(v)), "encoded twice": lambda v: quote(v, safe="")}
    if weakness == "CWE-89":
        ways["comments for spaces"] = lambda v: v.replace(" ", "/**/")
    for name, how in ways.items():
        yield name, request | {place: change(request[place], how) for place in PLACES if place in request}


def send(client, request, known=None):
    request = change(copy.deepcopy(request), lambda v: re.sub(r"\{\{([a-z_]+)\}\}", lambda m: (known or {}).get(m[1], m[0]), v))
    extra = {"data" if k == "form" else k: request[k] for k in ("form", "json", "headers") if k in request}
    return client.request(request["method"], request["path"], params=request.get("query"), **extra)


def succeeded(reply, success):
    return reply.status_code == success.get("status", reply.status_code) and success["body_contains"] in reply.text


def replay(client, steps):
    """Run the exploit as Red did, carrying cookies and extracted values along. Return succeeded | blocked | failed."""
    known = {}
    for step in steps:
        poc = step["verified_poc"]
        reply = send(client, poc["request"], known)
        if MARK in reply.headers:
            return "blocked"
        if not succeeded(reply, change(poc["success"], lambda v: re.sub(r"\{\{([a-z_]+)\}\}", lambda m: known.get(m[1], m[0]), v))):
            return "failed"
        if e := poc.get("extract"):
            tail = reply.text.partition(e["after"])[2]
            value, found, _ = tail.partition(e["before"])
            if not found:
                return "failed"
            known[e["name"]] = value
    return "succeeded"


def retest(url, finding, rules, apply, withdraw):
    """Return (status, reason, tests). The rules stay deployed only if the status is `mitigated`."""
    tests, steps = [], steps_of(finding)
    note = lambda phase, name, result, ok: tests.append({"phase": phase, "test": name, "result": result, "ok": ok})
    client = lambda: httpx.Client(base_url=url, trust_env=False, follow_redirects=False, timeout=2)
    controls = [(r["step"], steps[r["step"]]["verified_poc"].get("control")) for r in rules]

    def control(phase):
        for n, c in controls:
            if c:
                with client() as http:
                    reply = send(http, c["request"])
                fine = MARK not in reply.headers and succeeded(reply, c["success"])
                note(phase, f"normal request, step {n + 1}", "works" if fine else "blocked" if MARK in reply.headers else "fails", fine)
        return all(t["ok"] for t in tests if t["phase"] == phase and t["test"].startswith("normal"))

    deployed = False
    try:
        check_target(url)
        with client() as http:
            before = replay(http, steps)
        note("before", "exploit", before, before != "failed")
        if before == "failed":
            return "inconclusive", "Red's exploit does not work here even without the patch, so a block would prove nothing.", tests
        if not control("before"):
            return "inconclusive", "The normal request fails even without the patch, so its effect on real users cannot be judged.", tests
        deployed = True
        apply()
        with client() as http:
            after = replay(http, steps)
        note("after", "exploit", after, after == "blocked")
        for r in rules:
            for name, request in [("attack", steps[r["step"]]["verified_poc"]["request"]), *variants(steps[r["step"]]["verified_poc"]["request"], r["weakness"])]:
                with client() as http:
                    stopped = MARK in send(http, request).headers
                note("after", f"step {r['step'] + 1}, {name}", "blocked" if stopped else "not blocked", stopped)
        usable = control("after")
        if usable and all(t["ok"] for t in tests):
            deployed = False       # keep it
            missing = [str(n + 1) for n, c in controls if not c]
            return "mitigated", "The exploit worked before the patch and is blocked now." if before == "succeeded" else \
                "An earlier patch already blocked the exploit. This one blocks it too.", tests + ([{"phase": "after", "test": f"normal request, step {', '.join(missing)}",
                "result": "not tested: Red supplied none", "ok": None}] if missing else [])
        return "failed", "The patch did not stop every form of the exploit, so it was removed." if usable else \
            "The patch blocked normal use, so it was removed.", tests
    except (httpx.HTTPError, ValueError, OSError) as error:
        note("error", "connection", type(error).__name__, False)
        return "inconclusive", "The re-test could not be completed, so nothing is proven. No patch was left in place.", tests
    finally:
        if deployed:
            withdraw()
