"""M06-02: lateral movement as a graph. Machines are nodes and each successful remote logon is an edge.

An edge is new if the same pair was not seen at least a day earlier. Two shapes are reported: a chain of new edges
through three or more machines, each step later than the one before, and one source reaching many new machines quickly.
A new administrator can look the same, so a hit is always `uncertain`.
"""
from collections import defaultdict, deque

from .slow import Campaign

LEARN, CHAIN_SPAN = 24 * 3600, 4 * 3600
FAN_SPAN, FAN_HOSTS = 3600, 4


def edges(events, name_of_ip, name_of_host):
    """(event, source, target) for remote logons by people. Machine accounts log on everywhere all day."""
    for e in events:
        if e.kind == "auth_ok" and e.src_ip and e.host_id and e.user and not e.user.endswith("$") and e.user != "anonymous logon":
            source, target = name_of_ip(e.src_ip), name_of_host(e.host_id)
            if source != target and not e.src_ip.startswith("127."):
                yield e, source, target


def movements(events, name_of_ip=lambda ip: ip, name_of_host=lambda h: h):
    """Return {address the movement started from: [Campaign]}. `events` must be in time order."""
    first, chains, fans, hits = {}, {}, defaultdict(deque), defaultdict(list)
    for e, source, target in edges(events, name_of_ip, name_of_host):
        now = e.ts
        if now - first.setdefault((source, target), now) >= LEARN:
            continue
        before = chains.get(source, [])
        if before and (now - before[0][0].ts > CHAIN_SPAN or target in {n for _, a, b in before for n in (a, b)}):
            before = []
        chain = before + [(e, source, target)]
        old = chains.get(target, [])
        if len(chain) >= len(old) or now - old[0][0].ts > CHAIN_SPAN:
            chains[target] = chain
        if len(chain) >= 2:
            hits[chain[0][0].src_ip].append(("chain", chain, now))
        fan = fans[source]
        fan.append((e, source, target))
        while now - fan[0][0].ts > FAN_SPAN:
            fan.popleft()
        if len({t for _, _, t in fan}) >= FAN_HOSTS:
            hits[e.src_ip].append(("fan", list(fan), now))
    return {origin: list(campaigns(found)) for origin, found in hits.items()}


def campaigns(found):
    """Join hits of the same shape that share a logon, so that one movement gives one campaign."""
    groups = []
    for shape, path, completed in found:
        ids = {id(e) for e, _, _ in path}
        same = next((g for g in groups if g["shape"] == shape and g["ids"] & ids), None)
        if not same:
            groups.append(same := {"shape": shape, "ids": set(), "edges": {}, "longest": [], "completed": completed})
        same["ids"] |= ids
        same["edges"].update({id(e): e for e, _, _ in path})
        if len(path) > len(same["longest"]):
            same["longest"] = path
    for g in groups:
        path = g["longest"]
        if g["shape"] == "chain":
            reason = "logons moved from machine to machine along connections not seen before: " + " -> ".join([path[0][1], *(t for _, _, t in path)])
            feature = {"feature": "logon_chain", "meaning": "new logon steps in a row", "value": len(path)}
        else:
            targets = sorted({t for _, _, t in path})
            reason = f"{path[0][1]} logged on to {len(targets)} machines it had not used before: {', '.join(targets)}"
            feature = {"feature": "logon_fan_out", "meaning": "new machines reached within an hour", "value": len(targets)}
        evidence = sorted(g["edges"].values(), key=lambda e: e.ts)
        yield Campaign("T1021.004" if all(e.source == "linux" for e in evidence) else "T1021", reason, [feature], evidence, g["completed"], "Logon graph")
