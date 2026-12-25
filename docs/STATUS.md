# Status against the SRS

| Feature | State |
|---|---|
| M05-01..04 collection and normalisation | FortiGate, Cisco, Suricata, Windows and Linux parsers done. Suricata also read a real log file. Normal activity from a real Ubuntu VM was collected and parsed. `lab/collect.py` pulls Linux and Suricata logs on request |
| M06-01 rules, M06-02 ML, M06-03 XAI | Done |
| M06-04 triage | Done. The Ollama call is untested against a real model |
| M06-05 confusion matrix and trade-off | Done on synthetic data |
| M07-01 vendor abstraction | Calls are generated but not sent or checked on devices. No `isolate_host` yet |
| M07-02 human approval, M07-03 self-DoS guard | Done |
| M07-04 virtual patch re-test | Not started (needs Red findings) |
| M01-02 assets in, M01-05 incidents out | Client done. Not tested against the real GRC service |
| M01-06 analyst workspace | API only, no screen yet |
| E02-01 concept drift | Measured, **not solved** (see below) |

## Real data processed so far

- **Linux (live):** normal activity and a real attack chain (failed SSH logins -> successful login -> cron backdoor) captured from the `blue-lab-ubuntu` VM. Detected as T1110.001 + T1053.003, with every evidence line a real log.
- **Windows (real log file):** 2,377 real Security events (771x 4624, 1,606x 4625) across 190 hosts, from an earlier dataset. The pipeline raised 76 incidents (61 malicious, 15 uncertain); the spraying rule (T1110.003) fired on the source that hit 9 accounts in one five-minute window. All blocks were refused because the sources are outside the lab networks.
- **Windows (live):** not done. No Windows Server ISO is on this machine and there is too little free RAM to run a domain controller beside the other VMs. To collect live Windows logs: build a DC, then pipe `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625,4769,4688} | %{ $_.ToXml() }` (one event per line) into `lab/collect.py`.

## Known limits

- **All results come from synthetic logs** made by `blue/simulate.py`. They show the pipeline works, not how it
  would perform on a real network. Real lab logs are needed before quoting these numbers as a finding.
- **Blind spots.** Slow DNS tunnelling with dictionary words is missed completely, and most low-and-slow spraying
  is missed. Both look normal inside a single five-minute window. Run `python3 -m blue.evaluate` for the figures.
  No wrong containment results, but nobody is warned either. A longer window and a rare-domain check are the likely
  fixes. Test any fix on a *new* variant.
- The addresses in `data/assets.json` are invented lab values. Replace them with your own, and update `LAB` and
  `PROTECTED` in `blue/soar.py`.
- Incidents live in memory and are lost on restart. The audit log and outbox stay on disk. The outbox is not resent automatically.
- The audit chain detects edits, but not someone deleting the newest entries or rewriting the whole file.
- The analyst's name is typed in, not verified, because all analysts share one token.
