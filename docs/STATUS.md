# Status against the SRS

| Feature | State |
|---|---|
| M05-01..04 collection and normalisation | FortiGate, Cisco, Suricata, Windows and Linux parsers done. Suricata also read a real log file. Normal activity from a real Ubuntu VM was collected and parsed. `lab/collect.py` pulls Linux and Suricata logs on request |
| M06-01 rules, M06-02 ML, M06-03 XAI | Done |
| M06-04 triage | Done. The Ollama call is untested against a real model |
| M06-05 confusion matrix and trade-off | Done on synthetic data |
| M07-01 vendor abstraction | `block_ip`, `disable_user` and `isolate_host` calls, and the calls to undo them, are generated but not sent or checked on devices |
| M07-02 human approval, M07-03 self-DoS guard | Done |
| M07-04 virtual patch re-test | Done in the lab, with mock findings: replay, patch, re-test, MTTR. Not tried with Red's real output. JSON only, no SARIF yet |
| M01-02 assets in, M01-05 incidents out | Client done. Not tested against the real GRC service |
| M01-06 analyst workspace | Done: list, explanation, evidence, approve, reject and undo. Tested in Chromium. Decision history is only in the audit log |
| E02-01 concept drift | Partly solved: slow campaigns are now flagged for a person, down to a speed limit (see below) |

## Real data processed so far

- **Linux (live):** normal activity and a real attack chain (failed SSH logins -> successful login -> cron backdoor) captured from the `blue-lab-ubuntu` VM. Detected as T1110.001 + T1053.003, with every evidence line a real log.
- **Windows (real log file):** 2,377 real Security events (771x 4624, 1,606x 4625) across 190 hosts, from an earlier dataset. The pipeline raised 76 incidents (61 malicious, 15 uncertain); the spraying rule (T1110.003) fired on the source that hit 9 accounts in one five-minute window. All blocks were refused because the sources are outside the lab networks.
- **Windows (live):** not done. No Windows Server ISO is on this machine and there is too little free RAM to run a domain controller beside the other VMs. To collect live Windows logs: build a DC, then pipe `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625,4769,4688} | %{ $_.ToXml() }` (one event per line) into `lab/collect.py`.

## Known limits

- **All results come from synthetic logs** made by `blue/simulate.py`. They show the pipeline works, not how it
  would perform on a real network. Real lab logs are needed before quoting these numbers as a finding.
- **Slow attacks.** `blue/slow.py` flags slow DNS tunnelling and low-and-slow spraying, which look normal inside one
  five-minute window. On 40 synthetic campaigns per kind (`python3 -m blue.evaluate_slow`), it flagged 40/40 of each attack,
  including held-out variants not used to choose the thresholds. The five-minute windows alone flagged 0/40. Median time to detect was
  2.4 to 5.2 hours. The same author wrote the variants and the checks, so real slow attacks are still needed as proof.
- **What the slow checks still miss.** Fewer than 20 DNS names in 6 hours, or fewer than 8 accounts in 24 hours (0/40 for both).
  They also miss attacks spread over many source addresses or domains, and a tunnel domain queried by 3 or more clients.
- **Known false alarm.** A legitimate site with hashed names that only one or two people visit looks the same as a tunnel (40/40 flagged).
  Shared offices were flagged 1/40. These go to a person and never block automatically. Adding the reviewed
  domain to `data/trusted_domains.json` removes the alarm (0/40) without changing attack detection. The list ships empty.
- **Trust is a blind spot.** A tunnel under a trusted domain is missed by the slow check. The five-minute model still looks at it.
- `blue.evaluate` still shows `drift_tunnel` and most `drift_spray` as benign. It judges single windows, so the slow checks do not apply there.
- The addresses in `data/assets.json` are invented lab values. Replace them with your own, and update `LAB` and
  `PROTECTED` in `blue/soar.py`.
- The service saves its state in `out/state.db` and continues from it after a restart or crash. The file holds raw logs, is not encrypted,
  and has no backup. The outbox is not resent automatically.
- If the service dies while handling a batch or decision, the audit log can hold an entry for work that was not saved. Send the batch or decide again.
- The audit chain detects edits, but not someone deleting the newest entries or rewriting the whole file.
- **Isolation.** The generated host commands cover IPv4 only. The FortiGate and ASA calls stop only traffic that crosses the firewall. The inventory
  has no operating system, so both Linux and Windows commands are listed.
- **Virtual patches** cover five weaknesses (SQL injection, XSS, path traversal, SSRF, command injection), only when the attack is in the query or
  body. Access-control flaws such as IDOR are marked as needing a code fix. A patch hides a weakness, it does not remove it, and a determined
  attacker may find a form the rules miss. Re-tests run Red's exploit for real, so they can change data in the lab application.
- **Finding format.** The handout names the fields but not the layout of `verified_poc` and `chain_steps`. Ours is a proposal to agree with Red.
- **After a release** the incident is reported to GRC as `open` unless it was marked as recovered, because the contract has no status for "cleaned up" or "false alarm". The reason is
  kept with the action and in the audit log. Releases have no time limit or reminder.
- The analyst's name is typed in, not verified, because all analysts share one token.
