# Status against the SRS

| Feature | State |
|---|---|
| M05-01..04 collection and normalisation | FortiGate, Cisco, Suricata, Windows (Security, Sysmon, service installs) and Linux (sshd, sudo, auditd for cron, systemd and outbound connections) parsers done. Linux and Suricata also read real logs. No real Windows logs yet |
| M06-01 rules, M06-02 ML and logon graph, M06-03 XAI | Done. The Windows parts are proven on synthetic logs only |
| M06-04 triage | Done, with an optional AI summary from a local model. Tested with `llama3.2` (3B) through Ollama |
| M06-05 confusion matrix and trade-off | Done on synthetic data |
| M07-01 vendor abstraction | `block_ip`, `disable_user` and `isolate_host` calls, and the calls to undo them, are generated for FortiGate, ASA, Linux and Windows. `block_ip` and `isolate_host` are also carried out for real on the Ubuntu lab VM, confirmed there and undone. Nothing has been sent to a FortiGate, ASA, Windows machine or domain |
| M07-02 human approval, M07-03 self-DoS guard | Done |
| M07-04 virtual patch re-test | Done in the lab, with mock findings: replay, patch, re-test, MTTR. Not tried with Red's real output. JSON only, no SARIF yet |
| M01-02 assets in, M01-05 incidents out | Client done. Not tested against the real GRC service |
| M01-06 analyst workspace | Done: list, explanation, evidence, approve, reject and undo. Tested in Chromium. Decision history is only in the audit log |
| E02-01 concept drift | Partly solved: slow campaigns are now flagged for a person, down to a speed limit (see below) |

## Real data processed so far

- **Linux (live), first capture:** normal activity and a real attack chain (failed SSH logins -> successful login -> cron backdoor) from the `blue-lab-ubuntu` VM.
  The attack is flagged as T1110.001 + T1053.003, now as *uncertain*; before the model was retrained for step 2 it was *malicious*. The normal capture raises nothing (it used to raise one false alarm).
- **Linux (live), second capture:** failed logins, a systemd unit written, and bash opening connections. Flagged *uncertain* as T1110.001 + T1543.002 + T1059.004.
- **Windows: none.** Earlier versions of this file called 2,377 Windows events "real". That was wrong: the dataset's own label file says `"synthetic": true`. The events use
  the real event-XML layout, so they do test the parser, but they come from another generator, not from a network.
- **Windows (live):** not done. No Windows Server ISO is on this machine and there is too little free RAM to run a domain controller beside the other VMs. To collect live Windows logs: build a DC, then pipe `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625,4657,4688,4697,4698,4769} | %{ $_.ToXml() }` (one event per line) into `lab/collect.py`. Do the same for the Sysmon log and for System event 7045.

## Known limits

- **All accuracy figures come from synthetic logs** made by `blue/simulate.py`. The real Linux captures above are too few to measure
  accuracy. The figures show the pipeline works, not how it would perform on a real network.
- **Windows and Linux persistence, commands and shells.** On 1,200 synthetic windows: precision 0.998 and recall 0.938 for *malicious*;
  recall 0.988 with 5.5% false alarms when *uncertain* counts too. The simulator changed, so these do not compare with earlier figures.
- **`drift_persist` is no longer an unseen test.** It was first missed in 157 of 200 windows. The rule for programs started from a user-writable folder was added after seeing
  that, so its 200/200 (all *uncertain*) shows the rule works, not that new attacks would be caught.
- **Missed: `drift_shell`, 0 of 200.** A reverse shell through perl or ruby on port 443 after a valid logon looks like normal traffic. Command matching is by known patterns,
  so an attacker who rewrites the command can avoid it. The Linux rules see only IPv4 connections made by logged-in users, not by services.
- **Logon graph.** Found 40/40 synthetic lateral movements and 40/40 of a slower variant (median 0.3 h and 1.0 h), and 0/40 of one slower than its limits. It has not seen
  a real movement. Every route is new on the first day, so expect false alarms until a day of logons is stored. It needs source addresses that match `data/assets.json` to join the steps.
- **More false alarms from shared addresses and old passwords.** After retraining, a synthetic day behind one shared address raised an alarm in 24 of 40 runs (13 before; 21 with fixed windows), and a device retrying an old password in 9 of 40 (5 before).
- **The uncertain band is narrow** (0.41 to 0.47), so the model alone rarely says *uncertain*. *Malicious* can therefore mean a score just under 0.5. Automatic blocking still needs 0.9.
- **Slow guessing against one account, and use of a stolen password, are not detected.** `python3 -m lab.score_auth` shows this on a labelled dataset from another generator.
  That dataset marks itself not eligible for scoring until its labels are reviewed, so no accuracy is quoted from it.
- **AI summaries can still be wrong.** In one run of `lab.try_ai` with `llama3.2`, the check accepted 7 of 9 and refused 2 for unsupported claims. Reading the 7 found one factual error
  ("an average of three attempts" where the fact says at most 3) and one that left out a technique. Each took 14 to 37 seconds, or up to about a minute when the model had to load first. Nine is too few for a rate, and
  the check was written while reading the same model's answers. A larger model may do better but needs more memory.
- **Hosted Qwen compared with local.** The same seven synthetic incidents, read by hand:

  | | Local `llama3.2` (3B) | Hosted `Qwen3.8-27B-FP8` |
  |---|---|---|
  | Accepted by the check | 6 of 7 (two tries allowed) | 7 of 7 (one try) |
  | Accepted with an error or omission | 2 | 0 found |
  | Time per summary | 15 to 37 s | 3 to 11 s |
  | Facts leave the machine | No | Yes, with names replaced |

  Seven is too few for a rate. Two of the nine local incidents, including the second one the local model was refused on, were not tried on Qwen. It has not been tried from the analyst screen.
  The program cannot check that the data is synthetic: that is up to the person who turns it on.
- **AI in Docker** is not tested. Blue must run where it can reach Ollama.
- **Windows overlap, so the clock no longer splits an attack.** With fixed five-minute windows, a live attack that crossed a mark dropped from *malicious* to *uncertain*, and a simulated copy raised nothing.
  The logs of a real ten-second attack on the lab VM, moved to each of the 300 possible start seconds, gave *malicious* every time with overlapping windows. Fixed windows missed 3 and gave *uncertain* for 4.
  On 1,200 synthetic cases starting at random moments, overlapping windows cut the missed attacks from 39 to 14 of 600. False alarms (*uncertain* included) rose from 21 to 33 of 600. An attack lasting
  between about four minutes and several hours can still be split, unless the slow checks or logon graph catch it.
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
- **Real containment** works on one Linux VM. In `lab.contain_demo`, a real SSH attack from a separate address was detected and blocked within about a second of approval; the attacker's open session died,
  Blue kept its access, undo worked, and a one-minute isolation ended by itself.
- **What it cannot stop.** The rules live on the attacked machine, so an attacker who is already root there can remove them. Blue notices within about 15 seconds and asks again, but
  a firewall in front of the machine would be stronger. An attacker on the same network who fakes Blue's address passes the rules. Blocks cover IPv4 addresses; isolation covers IPv6 too.
- **A restart of the VM lifts every block.** Blue notices and asks a person again. It does not put the block back by itself.
- **Isolation.** The generated host commands cover IPv4 only. The FortiGate and ASA calls stop only traffic that crosses the firewall. The inventory
  has no operating system, so both Linux and Windows commands are listed.
- **Virtual patches** cover five weaknesses (SQL injection, XSS, path traversal, SSRF, command injection), only when the attack is in the query or
  body. Access-control flaws such as IDOR are marked as needing a code fix. A patch hides a weakness, it does not remove it, and a determined
  attacker may find a form the rules miss. Re-tests run Red's exploit for real, so they can change data in the lab application.
- **Finding format.** The handout names the fields but not the layout of `verified_poc` and `chain_steps`. Ours is a proposal to agree with Red.
- **After a release** the incident is reported to GRC as `open` unless it was marked as recovered, because the contract has no status for "cleaned up" or "false alarm". The reason is
  kept with the action and in the audit log. Releases have no time limit or reminder.
- The analyst's name is typed in, not verified, because all analysts share one token.
