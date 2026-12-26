# Design decisions (handout section 4)

**One log schema.** Each vendor has one small parser that returns the SRS M05-04 fields. Unsupported logs are
rejected with a reason, never guessed. To add a vendor, add one function to `PARSERS`.

**Direct log feed.** Devices send syslog to `blue/syslog.py`, which only removes the wrapping and hands the vendor's line to the same parsers as the API. The sender's address selects the parser, so nothing is guessed, and unregistered senders are dropped.
Lines are analysed in small batches, with a pause as long as the last batch took, so a flood cannot lock the analyst out. When the queue is full, UDP lines are dropped and counted, and TCP senders have to wait.

**Windows input.** Real Windows Security logs arrive as event-XML, one `<Event>` per line, from `Get-WinEvent ... .ToXml()` or `wevtutil /f:xml`. The simulator emits the same fields as JSON. Both become one canonical event, so detection code never knows which it was. Tested against 2,377 synthetic events in the real layout. An event is identified by provider and number together, because event 1 or 13 means something else in another log.

**High-signal artifacts.** Windows logons (4624, 4625), tickets (4769), command lines (4688, Sysmon 1) and autostart changes (4657, 4697, 4698, 7045, Sysmon 13 and
19 to 21); Linux sshd, sudo and five auditd keys (cron, systemd, sudo rules, setuid changes, outbound IPv4 connections of logged-in users); Cisco DAI and ASA denies; FortiGate DNS. The IPv4 and
logged-in filters matter: without them most of the lab VM's connection records were local sockets. `python3 -m lab.measure_load` measures the load; results are in STATUS.md.

**Rules or ML.** Rules cover signatures with a clear definition: spraying, Kerberoasting, ARP poisoning, known attack
command lines, a shell that opens a connection itself, sudo commands that open a root shell, new setuid files, and autostart changes that follow failed logons, use a WMI subscription, or start a program from a folder any user can write to. The model covers behaviour without a crisp limit, mainly DNS tunnelling.

**Privilege escalation (T1548).** Three signs need no context: a sudo command that can open a shell (`sudo find -exec sh`), a program run with sudo from a folder any user can write to, and a new setuid file.
Changed sudo rules count only in a session that followed failed logons, and refused requests only from three up. A plain `sudo bash` is not flagged: administrators use it all day. A rule alone gives *uncertain*.

**Overlapping windows.** The model and rules judge five minutes at a time, with a new window every minute, so anything up to four minutes long is whole in at least one. Windows that add nothing
are skipped. Steps of 150, 100 and 60 seconds were compared on synthetic data; 60 missed the fewest attacks at about the same number of false alarms as 100.

**Slow campaigns.** Two checks count per source over hours: accounts that failed and never logged on (8 in 24 h), and
rarely repeated names under a domain used by at most two clients (20 in 6 h). They are rules, not model features, because the
model only sees five-minute windows. They ignore how random a name looks, since dictionary words defeat that. A hit is always *uncertain*.

**Logon graph.** Machines are nodes and successful remote logons are edges. Only edges first seen in the last 24 hours count, so daily routes go quiet by themselves. It reports a chain
through three or more machines within 4 hours, or one source reaching four new machines within an hour. A new administrator looks the same, so a hit is always *uncertain*. The alert is
raised on the address where the movement started.

**Trusted domains.** `data/trusted_domains.json` lists domains the slow DNS check skips. Each entry needs a reason, a reviewer and a
date, and covers the domain and everything below it. The service refuses to start on an invalid list or an entry such as `co.uk`. Trust the narrowest
name: on shared hosting, trust `yoursite.host.example`, not `host.example`, where an attacker can get a name too.

**Confidence is not explanation.** Confidence is the model's score. The explanation lists the rule, the SHAP
contribution of each feature, and the raw log lines. If a rule matches but the model disagrees, the result is
*uncertain*. An earlier version gave rule matches a fixed 0.99, which would have auto-blocked an administrator.

**No cheating (DEP-02).** Exercise tags are removed before parsing and stored apart. `extract()` reads only named
fields. A test proves that adding tags changes neither the features nor the rules.

**Vendor-neutral response.** Detection asks for `block_ip`, `disable_user` or `isolate_host`. Drivers translate this for FortiGate,
Cisco ASA, Linux and Windows. Host commands are only those for the machine's operating system. `os` is our optional addition to the asset profile: the handout's GRC contract does not have it, so without it Blue
goes by the logs the machine itself sends, and lists both kinds if it cannot tell.

**Who decides.**

| Situation | Result |
|---|---|
| Tier 3/4 asset, malicious, score of at least 0.9, evidence attached | Automatic block |
| Tier 1/2 asset, unknown asset, uncertain result, disabling an account, isolating a host, source is a company asset | Person decides, with the explanation shown |
| Domain controller, gateway, DNS, SIEM, GRC server, address outside the lab, unsafe name | Refused, even for a person |

**When to isolate.** Isolation is proposed only for a machine that may be under an attacker's control: a company asset that is the source of the
attack, a host acting with no known remote source, one with a changed autostart entry, an attack command or a shell calling out, or one used
as a step to the next machine. Being attacked is not enough. It always needs a person,
whatever the tier or score. The host can still reach the SIEM. An incident with a backdoored host stays open until someone decides, even if the
attacker's address was blocked automatically.

**Real actions.** On a machine listed in `BLUE_RESPONDERS`, an approved action is carried out instead of simulated.

- *Always a person.* Real actions are never automatic, whatever the tier or score.
- *Least privilege.* Blue logs on with its own account and key, which can run one script (`lab/blue-contain`) and nothing else. The script checks its input again and refuses to block Blue itself. It owns
  one nftables table and touches no other rule.
- *Ends by itself.* The kernel removes each rule after the approved time (1 hour unless the analyst picks another), even if Blue has crashed. The analyst is then asked again.
- *Proof before claims.* An action counts as done only when the machine's own rule list shows it. If the answer is unclear, Blue takes the action back and the incident stays undecided. The
  machine is asked again every 15 seconds. If a rule is gone, the incident is no longer called contained.
- *Fixed limit.* Only 192.168.56.0/24, the isolated VirtualBox network, is accepted. That is in the code, not in a setting.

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

**Times.** MTTD runs from the first evidence to the event that completed detection, in log time. The first evidence can be a stage
that only the model found: until 2026-12-26 those were left out, which made some times too short (28 s instead of 60 s in the Linux demo). MTTC runs from
incident creation to the last action, in real time, including any wait for approval. MTTR runs from incident creation until
recovery is proven by re-test or confirmed by an analyst, and is null until then. New evidence afterwards clears it.

**Analyst screen.** Three static files served by the API, with no framework or build step. Attackers write the log text, so it is only ever
inserted as text, control and direction-changing characters are shown as codes, and the content security policy allows no inline script or
outside server. The page itself needs no token because it holds no data. The session stays in the browser tab until it is closed.

- *Overview first.* It answers what needs a person now, how fast Blue is, and whether logs still arrive. Times are medians, because one slow campaign would distort a mean, and each says how many incidents it covers. There is no trend chart: a few incidents make no trend.
- *Detection quality.* The page shows the committed results in `data/`, not a live measurement, because no one knows the true answer for live logs. The results carry a fingerprint of the detection code and the thresholds; if either differs from the running detector, the page says so. Misses are listed as openly as catches.
- *Activity history.* A read-only view of the audit log itself, not a second record that could disagree with it. Until 2026-12-26 the entry for removing a virtual patch did not name the analyst or their reason; it now does.
- *Log sources.* It lists inventory machines that send no logs of their own, because a machine Blue cannot see looks exactly like a quiet one.
- *Reasons before buttons.* What happened comes first, then why Blue flagged it, then the decision. On a wide screen the decision sits beside the reasons; on a narrow one it comes after them. The most dangerous open incident is listed first and opened by itself.
- *Attack timeline.* One entry per stage, with its own log lines. A stage shows only what that technique left behind; the logon between two stages is marked "Not suspicious alone". The evidence sent to GRC is also taken from every stage in turn. It used to be the first eight matching lines, so a later stage could be missing.
- *Commands before approval.* They come from the same code that runs them, and a test checks that both are equal.
- *Colours.* Red raised the score and blue lowered it. The pair passes a colour-blindness check in light and dark, and every bar also says so in words.

**Analyst logins.** People sign in with a username and password; scripts use a personal token. The name in the audit log comes from the login, never from the request; a name sent by a client is ignored. `.env` holds a salted scrypt hash of each password, which is slow on purpose because people choose guessable ones. A correct password opens a session for 12 hours, kept in memory, so a restart signs everyone out. Five wrong tries block that name for a minute. So somebody could keep an analyst out by guessing on purpose; the short wait limits this. Tokens are 32 random bytes, so a fast SHA-256 fingerprint is enough for them. As soon as one person has a login the shared token stops working, since it would stay a way to act without a name. Used alone, its actions are recorded as "Shared login".

**LLM (OQ-01).** Optional, local through Ollama, and only when an analyst asks. The next-step advice comes from our own ATT&CK notes, never from the model.

- *What it sees.* A short list of facts from our own rules. Log lines, alert titles and domain names are left out, because attackers choose them and could hide instructions in them.
- *What is refused.* Code checks the answer against those facts: numbers, source, target, their direction, technique names, and claims such as "blocked" or "exfiltrated". After two
  failed tries the analyst is told why there is no summary. The check cannot prove a sentence true, so the text is always marked as AI-written.
- *What it can change.* Nothing. It is not used for detection or actions and is not sent to GRC. Each request, answer or refusal is in the audit log. If the facts change, the summary is no longer shown.
- *Why on request.* On this laptop's CPU one answer takes about 20 to 60 seconds. The first version called the model during log intake, which would have stopped detection for that long per incident.
- *Where it may run.* By default only on this machine or a private address. Ollama's cloud models are refused at startup, since they would send lab data out.
- *Hosted Qwen.* An option for synthetic data, chosen with its own setting so that a key alone never sends anything. Addresses and machine names are replaced before sending and put
  back afterwards. If an address cannot be replaced, nothing is sent. Technique names, counts and ports do leave. The screen and the audit log name the service.
