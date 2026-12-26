# Design decisions (handout section 4)

**One log schema.** Each vendor has one small parser that returns the SRS M05-04 fields. Unsupported logs are
rejected with a reason, never guessed. To add a vendor, add one function to `PARSERS`.

**Windows input.** Real Windows Security logs arrive as event-XML, one `<Event>` per line, from `Get-WinEvent ... .ToXml()` or `wevtutil /f:xml`. The simulator emits the same fields as JSON. Both become one canonical event, so detection code never knows which it was. Tested against 2,377 real events.

**High-signal artifacts.** Windows 4624, 4625, 4769 and 4688; Linux sshd, sudo and one auditd key on cron
directories; Cisco DAI and ASA denies; FortiGate DNS. Watching one auditd key keeps endpoint load low, but
its actual cost has not been measured.

**Rules or ML.** Rules cover signatures with a clear definition: spraying, Kerberoasting, ARP poisoning and cron
changes after failed logons. The model covers behaviour without a crisp limit, mainly DNS tunnelling.

**Slow campaigns.** Two checks count per source over hours: accounts that failed and never logged on (8 in 24 h), and
rarely repeated names under a domain used by at most two clients (20 in 6 h). They are rules, not model features, because the
model only sees five-minute windows. They ignore how random a name looks, since dictionary words defeat that. A hit is always *uncertain*.

**Trusted domains.** `data/trusted_domains.json` lists domains the slow DNS check skips. Each entry needs a reason, a reviewer and a
date, and covers the domain and everything below it. The service refuses to start on an invalid list or an entry such as `co.uk`. Trust the narrowest
name: on shared hosting, trust `yoursite.host.example`, not `host.example`, where an attacker can get a name too.

**Confidence is not explanation.** Confidence is the model's score. The explanation lists the rule, the SHAP
contribution of each feature, and the raw log lines. If a rule matches but the model disagrees, the result is
*uncertain*. An earlier version gave rule matches a fixed 0.99, which would have auto-blocked an administrator.

**No cheating (DEP-02).** Exercise tags are removed before parsing and stored apart. `extract()` reads only named
fields. A test proves that adding tags changes neither the features nor the rules.

**Vendor-neutral response.** Detection asks for `block_ip`, `disable_user` or `isolate_host`. Drivers translate this for FortiGate,
Cisco ASA, Linux and Windows.

**Who decides.**

| Situation | Result |
|---|---|
| Tier 3/4 asset, malicious, score of at least 0.9, evidence attached | Automatic block |
| Tier 1/2 asset, unknown asset, uncertain result, disabling an account, isolating a host, source is a company asset | Person decides, with the explanation shown |
| Domain controller, gateway, DNS, SIEM, GRC server, address outside the lab, unsafe name | Refused, even for a person |

**When to isolate.** Isolation is proposed only for a machine that may be under an attacker's control: a company asset that is the source of the
attack, a host acting with no known remote source, or a host whose cron was changed. Being attacked is not enough. It always needs a person,
whatever the tier or score. The host can still reach the SIEM. An incident with a backdoored host stays open until someone decides, even if the
attacker's address was blocked automatically.

**Virtual patches.** A patch is a claim that needs proof. Red's exploit must work before the patch, the WAF itself must block it and disguised
variants afterwards (recognised by a header the application cannot forge), and a normal request must still work. Otherwise the rule is removed
and the result says so. Rules are scoped to the path and weakness Red proved, to limit harm to normal users. A person approves each one.
Exploits are replayed only to addresses in a hard-coded lab list. If a host may be compromised, a patch alone never counts as recovery.

**Undo.** An analyst can release any action in force, with a reason. The device holds one block however many incidents asked for it, so a release
applies to all of them. If new evidence arrives afterwards the action is proposed again, but never applied automatically: a person set it free,
so only a person may act on it again.

**Event retention.** The service keeps the most recent 100,000 events to bound memory, trimmed after detection, not before. An earlier design kept only the last two hours relative to the newest event, which silently dropped almost everything when replaying a multi-week log file.

**Restarts.** The API saves events, incidents and batch results in one SQLite file, one transaction per batch or decision. Events are saved
too, because incidents are recalculated from them and slow campaigns span hours. A second service on the same file, a damaged file or
one from another version stops startup instead of silently starting empty. The demo and `lab.collect` do not save state, so each replay starts clean.

**Times.** MTTD runs from the first evidence to the event that completed detection, in log time. MTTC runs from
incident creation to the last action, in real time, including any wait for approval. MTTR runs from incident creation until
recovery is proven by re-test or confirmed by an analyst, and is null until then. New evidence afterwards clears it.

**Analyst screen.** Three static files served by the API, with no framework or build step. Attackers write the log text, so it is only ever
inserted as text, control and direction-changing characters are shown as codes, and the content security policy allows no inline script or
outside server. The page itself needs no token because it holds no data. The token stays in the browser tab until it is closed.

**LLM (OQ-01).** Optional and local through Ollama. It only rewrites the finished brief, never sees raw logs, and
cannot affect detection or response.
