# Status against the SRS

| Feature | State |
|---|---|
| M05-01..04 collection and normalisation | FortiGate, Cisco, Suricata, Windows (Security, Sysmon, service installs) and Linux (sshd, sudo, auditd for cron, systemd, sudo rules, setuid files and outbound connections) parsers done. Linux and Suricata also read real logs. Windows also reads PowerShell script logs (4104). No Windows machine of our own; tested on 125 attack logs recorded by others (`data/recorded`) |
| M06-01 rules, M06-02 ML and logon graph, M06-03 XAI | Done. On the 125 recorded Windows attacks, 47 are flagged (`data/evaluation_recorded.json`) |
| M06-04 triage | Done, with an optional AI summary from a local model. Tested with `llama3.2` (3B) through Ollama |
| M06-05 confusion matrix and trade-off | Done on synthetic data. Shown on the Detection quality page |
| M07-01 vendor abstraction | `block_ip`, `disable_user` and `isolate_host` calls, and the calls to undo them, are generated for FortiGate, ASA, Linux and Windows. `block_ip` and `isolate_host` are also carried out for real on the Ubuntu lab VM, confirmed there and undone. Nothing has been sent to a FortiGate, ASA, Windows machine or domain |
| M07-02 human approval, M07-03 self-DoS guard | Done |
| M07-04 virtual patch re-test | Done in the lab, with mock findings: replay, patch, re-test, MTTR. Not tried with Red's real output. JSON only, no SARIF yet |
| M01-02 assets in, M01-05 incidents out | Client done. Not tested against the real GRC service |
| M01-06 analyst workspace | Done: overview page (open decisions, median times, techniques, targeted machines), log sources with blind spots, activity history from the audit log, list with search, attack timeline, score and reasons, commands shown before approval, approve, reject and undo. Tested in Chromium, light, dark and phone width. The activity history has no export |
| E02-01 concept drift | Partly solved: slow campaigns are now flagged for a person, down to a speed limit (see below) |

## Real data processed so far

- **Linux (live), first capture:** normal activity and a real attack chain (failed SSH logins -> successful login -> cron backdoor) from the `blue-lab-ubuntu` VM.
  The attack is flagged as T1110.001 + T1053.003, now as *malicious* (score 0.59). Earlier versions of the model gave *uncertain*. The normal capture raises nothing (it used to raise one false alarm).
- **Linux (live), second capture:** failed logins, a systemd unit written, and bash opening connections. Flagged *malicious* (score 0.54) as T1110.001 + T1543.002 + T1059.004; earlier versions gave *uncertain*.
- **Linux (live), privilege escalation:** `python3 -m lab.privesc_demo` guesses passwords, logs on, opens a root shell through `sudo find`, makes a file setuid and writes a sudo rule file. *Malicious*, score 0.98,
  T1548.001 + T1548.003 + T1110.001, and still *malicious* (0.89) when judged together with ordinary sudo work done just before. That work alone raised nothing. An earlier model gave the combined session only *uncertain*, and the
  training data was then corrected (see below), so this session is no longer an independent test.
- **Windows: none of our own.** 125 attack logs recorded in other people's labs are used for testing only (`data/recorded`); they hold no normal work. Earlier versions of this file called 2,377 Windows events "real". That was wrong: the dataset's own label file says `"synthetic": true`. The events use
  the real event-XML layout, so they do test the parser, but they come from another generator, not from a network.
- **Windows (live):** not done. No Windows Server ISO is on this machine and there is too little free RAM to run a domain controller beside the other VMs. To collect live Windows logs: build a DC, then pipe `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625,4657,4688,4697,4698,4769} | %{ $_.ToXml() }` (one event per line) into `lab/collect.py`. Do the same for the Sysmon log and for System event 7045.

- **Linux (live), direct feed:** the VM sent its own logs by syslog (TCP) to Blue in Docker during a real attack. The incident was on Blue 0.6 s after the attack ended (*malicious*, 0.95). With Blue stopped, logons on the VM still worked, and the
  lines kept there arrived after the restart.

## Known limits

- **Syslog.** Tried for real only with rsyslog on the lab VM. The FortiGate, Cisco and Windows wrappings follow the vendors' documented formats but no such device has sent any. There is no encryption or login: on UDP anyone on the network can fake a
  registered address and invent or flood logs, so use a separate management network. Lines waiting in memory are lost if Blue crashes. A silent device is marked on the Overview and Log sources pages after 10 minutes, but raises no alarm. Cisco times without a zone are read as UTC.
  20,000 DNS lines sent at once were analysed in 11 s; other mixes were not measured. rsyslog may merge repeated lines ("message repeated 2 times"), which Blue does not count.

- **All accuracy figures come from synthetic logs** made by `blue/simulate.py`. The real Linux captures above are too few to measure
  accuracy. The figures show the pipeline works, not how it would perform on a real network.
- **Current figures.** On 1,200 synthetic windows: precision 0.993 and recall 0.960 for *malicious*;
  recall 0.973 with 4.8% false alarms when *uncertain* counts too. The simulator changed, so these do not compare with earlier figures.
- **`drift_persist` is no longer an unseen test.** It was first missed in 157 of 200 windows. The rule for programs started from a user-writable folder was added after seeing
  that, so its 200/200 (all *uncertain*) shows the rule works, not that new attacks would be caught.
- **Missed: `drift_shell`, 0 of 200.** A reverse shell through perl or ruby on port 443 after a valid logon looks like normal traffic. Command matching is by known patterns,
  so an attacker who rewrites the command can avoid it. The Linux rules see only IPv4 connections made by logged-in users, not by services.
- **Privilege escalation (T1548).** Of 76 synthetic cases in the test set, 75 were *malicious* and 1 *uncertain*. **Missed: `drift_privesc`, 0 of 200.** A root shell typed inside `less`, `vim` or `man` started with sudo leaves only that program's name
  in the log. A plain `sudo bash`, kernel exploits, setuid changes made through 32-bit system calls, and abuse of setuid programs that were already there are not detected either. Honest use of `find -exec sh` or `chmod u+s` goes to a person.
- **Endpoint load** (`python3 -m lab.measure_load`, 2-CPU lab VM, 12 alternating rounds, Blue's rules against auditing off, median elapsed time and middle half):

  | Work | Extra time |
  |---|---|
  | Start 300 programs | +6% (0 to +12) |
  | Archive and search files | +5% (-1 to +10) |
  | 40,000 `chmod` calls, none recorded | +42% (+38 to +56), about 2 µs per call |
  | 300 connections, all recorded | +38% (+25 to +68), about 55 µs per connection |

  Each recorded connection adds about 740 bytes of log and 0.1 ms of `auditd` CPU time. No record was lost; `auditd` used 3.3 MB. The last two rows are worst cases, not normal work. A server that opens thousands of connections a second
  as a logged-in user would need a narrower rule. Windows was not measured.
- **Training needed more data for the extra attack type.** With 1,600 windows, adding T1548 made a shared office raise an alarm on 40 of 40 synthetic days. Training on 4,800 windows, with quiet shared offices among the normal cases,
  brought it down to 27. The choice of size was made on other random seeds than the test set. Starting the service now takes about 16 seconds of training.
- **Two shortcuts the model had learned.** The live attack exposed the first: simulated attackers always logged on exactly once, so a second logon alone cut the score of a real attack from 0.93 to 0.31. The second: no simulated
  attack combined root access with a backdoor, so doing both scored lower than doing one. Both are fixed in `blue/simulate.py`. Other shortcuts of this kind may remain; only real data can show them.
- **Logon graph.** Found 40/40 synthetic lateral movements and 40/40 of a slower variant (median 0.3 h and 1.0 h), and 0/40 of one slower than its limits. It has not seen
  a real movement. Every route is new on the first day, so expect false alarms until a day of logons is stored. It needs source addresses that match `data/assets.json` to join the steps.
- **More false alarms from shared addresses and old passwords.** A synthetic day behind one shared address raises an alarm in 27 of 40 runs, and a device retrying an old password in 9 of 40.
- **The *uncertain* band** runs from 0.32 to 0.49, chosen on validation data. It moves when the model is retrained, so *malicious* can mean a score just under 0.5. Automatic blocking still needs 0.9.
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
  On 1,200 synthetic cases starting at random moments, overlapping windows cut the missed attacks from 33 to 16 of 600. False alarms (*uncertain* included) rose from 23 to 25 of 600. An attack lasting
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
- **Isolation.** The generated host commands cover IPv4 only. The FortiGate and ASA calls stop only traffic that crosses the firewall. The machine's
  operating system comes from the optional `os` field of the inventory, or else from the logs it sends. If neither is known, both Linux and Windows commands are listed.
- **Virtual patches** cover five weaknesses (SQL injection, XSS, path traversal, SSRF, command injection), only when the attack is in the query or
  body. Access-control flaws such as IDOR are marked as needing a code fix. A patch hides a weakness, it does not remove it, and a determined
  attacker may find a form the rules miss. Re-tests run Red's exploit for real, so they can change data in the lab application.
- **Finding format.** The handout names the fields but not the layout of `verified_poc` and `chain_steps`. Ours is a proposal to agree with Red.
- **After a release** the incident is reported to GRC as `open` unless it was marked as recovered, because the contract has no status for "cleaned up" or "false alarm". The reason is
  kept with the action and in the audit log. Releases have no time limit or reminder.
- Each analyst signs in with a username and password (`python3 -m blue.analysts password`), and the audit log takes the name from it. It proves whose login was used, not who used it. Sign-ins are logged. Sessions end after 12 hours, but script tokens do not expire. There are no roles and no second factor. Names recorded before 2026-12-26 were typed.
