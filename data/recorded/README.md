# Recorded Windows attacks

`windows_attacks.json.gz` holds 125 logs from [splunk/attack_data](https://github.com/splunk/attack_data) at commit
`5950536c6392deaf5332da997ce41c48f4ac4e05`, under the Apache License 2.0 (see [LICENSE](LICENSE)). Splunk's researchers and contributors
recorded them in test labs while real attack techniques were run. The log text is unchanged, except that bytes that are not valid UTF-8 were
replaced; the files were only packed together.

**How they were chosen**, before any of them was judged by Blue: every file of at most 3 MB under `datasets/attack_techniques/` that holds Windows
events as XML, for the 12 Windows techniques Blue has a check for. 64 larger files (32 of them XML) and 126 files in other formats (mainly JSON and plain text) were left out.

**Rules for use:** testing only. Never train or tune on them, or the result means nothing. They hold attack commands as text, so an antivirus
program may complain; nothing in them runs.

Run `python3 -m blue.evaluate_recorded`. It writes `data/evaluation_recorded.json`.

**A second, unseen check (2026-12-26).** The 28 larger XML files of up to 25 MB were kept aside until the service and task checks were finished.
Right technique: 11 of 28 before those checks, 18 after. They are too big to store here, and they are no longer unseen.
