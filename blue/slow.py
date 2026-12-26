"""M06: campaigns too slow to show inside one five-minute window.

Counts per source over hours instead of minutes. A hit is always `uncertain`:
a person is warned, and automatic containment is impossible on this evidence alone.
"""
import re
from collections import Counter, defaultdict
from dataclasses import dataclass

from .detect import WINDOW, Verdict

SPRAY_SPAN, SPRAY_ACCOUNTS, SPRAY_TRIES = 24 * 3600, 8, 6
DNS_SPAN, DNS_NAMES, DNS_UNIQUE, DNS_CLIENTS = 6 * 3600, 20, 0.8, 2
SECOND_LEVEL = {"ac", "co", "com", "edu", "gov", "net", "org"}      # so that a.co.uk is a domain and co.uk is not


@dataclass
class Campaign:
    technique: str
    reason: str
    features: list
    evidence: list
    completed: float      # log time at which the check first had enough evidence
    check: str = "Slow check"


def parent(name):
    """Registered domain, or None for names that are not somebody's domain (single labels, reverse lookups)."""
    parts = name.rstrip(".").split(".")
    if len(parts) < 3 or parts[-1] == "arpa":
        return None
    take = 3 if len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL else 2
    return ".".join(parts[-take:]) if len(parts) > take else None


def public_suffix(domain):
    """True for names such as co.uk, under which anyone can register."""
    parts = domain.split(".")
    return len(parts) < 2 or (len(parts) == 2 and len(parts[1]) == 2 and parts[0] in SECOND_LEVEL)


def is_trusted(name, trusted):
    """A trusted domain covers itself and everything below it, matched on whole labels."""
    parts = name.rstrip(".").split(".")
    return any(".".join(parts[i:]) in trusted for i in range(len(parts)))


def spans(events, limit, add, drop, enough):
    """Slide a window over time-ordered events. Yield (events, completion time), joining overlapping hits."""
    times, lo, hit = [e.ts for e in events], 0, None
    for i, e in enumerate(events):
        add(e)
        while times[i] - times[lo] > limit:
            drop(events[lo]); lo += 1
        if enough():
            if hit and lo <= hit[1]:
                hit[1] = i
            else:
                if hit:
                    yield events[hit[0]:hit[1] + 1], hit[2]
                hit = [lo, i, times[i]]
    if hit:
        yield events[hit[0]:hit[1] + 1], hit[2]


def spraying(events):
    """Accounts that failed a few times and never logged on from this source. People who mistype get in eventually."""
    fails, oks, quiet = Counter(), Counter(), set()

    def change(e, by):
        (fails if e.kind == "auth_fail" else oks)[e.user] += by
        (quiet.add if 0 < fails[e.user] <= SPRAY_TRIES and not oks[e.user] else quiet.discard)(e.user)

    logons = [e for e in events if e.kind in ("auth_fail", "auth_ok") and e.user]
    for found, completed in spans(logons, SPRAY_SPAN, lambda e: change(e, 1), lambda e: change(e, -1), lambda: len(quiet) >= SPRAY_ACCOUNTS):
        ok = {e.user for e in found if e.kind == "auth_ok"}
        evidence = [e for e in found if e.kind == "auth_fail"]
        users = {e.user for e in evidence} - ok
        yield Campaign("T1110.003", f"{len(users)} accounts failed from one source and never logged on from it",
                       [{"feature": "slow_failed_users", "meaning": "accounts with failed logons and no success", "value": len(users)}],
                       evidence, completed)


def tunnelling(events, clients, trusted=frozenset()):
    """Many names, almost never repeated, under a domain hardly anyone else uses. Ignores how random they look."""
    by_domain = defaultdict(lambda: defaultdict(list))      # two sensors may report the same query, so keep them apart
    for e in events:
        if e.kind == "dns_query" and (domain := parent(e.attrs["qname"])) and len(clients[domain]) <= DNS_CLIENTS \
                and not is_trusted(e.attrs["qname"], trusted):
            by_domain[domain][e.source].append(e)
    for domain, sensors in by_domain.items():
        names = Counter()

        def change(e, by):
            names[e.attrs["qname"]] += by
            if not names[e.attrs["qname"]]:
                del names[e.attrs["qname"]]

        enough = lambda: len(names) >= DNS_NAMES and len(names) / names.total() >= DNS_UNIQUE
        for found, completed in spans(max(sensors.values(), key=len), DNS_SPAN, lambda e: change(e, 1), lambda e: change(e, -1), enough):
            n = len({e.attrs["qname"] for e in found})
            yield Campaign("T1071.004", f"{n} different names queried under {domain}, a domain used by {len(clients[domain])} client(s)",
                           [{"feature": "slow_dns_names", "meaning": "different DNS names under one rare domain", "value": n}], found, completed)


def campaigns(events, actors=None, trusted=frozenset()):
    """Return {actor: [Campaign]}. `events` must be attributed and in time order; rarity is judged on all of them.
    `trusted` domains are skipped by the DNS check only."""
    clients, by_actor = defaultdict(set), defaultdict(list)
    for e in events:
        if e.kind == "dns_query" and (domain := parent(e.attrs["qname"])):
            clients[domain].add(e.actor)
        if actors is None or e.actor in actors:
            by_actor[e.actor].append(e)
    found = {a: [*spraying(mine), *tunnelling(mine, clients, trusted)] for a, mine in by_actor.items()}
    # Anything that fits in one short window is the job of detect.py.
    return {a: kept for a, cs in found.items() if (kept := [c for c in cs if c.evidence[-1].ts - c.evidence[0].ts > WINDOW])}


def verdict(c, score):
    """`score` is the highest model score of the short windows involved. It is reported, not used."""
    hours = (c.evidence[-1].ts - c.evidence[0].ts) / 3600
    fact, _, names = c.reason.partition(": ")
    if c.evidence[0].kind == "dns_query":       # an attacker chooses the domain
        fact = f"{c.features[0]['value']:g} different names were queried under one domain"
    elif names and re.fullmatch(r"[\w.:-]{1,64}(?:(?: -> |, )[\w.:-]{1,64})*", names):
        fact = c.reason
    return Verdict("uncertain", score, [c.technique], {
        "reasoning": f"{c.check} {c.technique}: {c.reason}, over {hours:.1f} hours. No short window shows this, so a person must decide.",
        "features": c.features, "model_score": round(score, 3), "novel": False, "basis": "slow", "completed": c.completed,
        "evidence": [{"timestamp_utc": e.timestamp_utc, "source": e.source, "kind": e.kind, "raw_log": e.raw_log[:500]} for e in c.evidence[:8]],
        "evidence_total": len(c.evidence)}, c.evidence, [f"{fact}, over {hours:.1f} hours"],
        [(c.technique, f"{c.reason}, over {hours:.1f} hours", c.evidence, True)])
