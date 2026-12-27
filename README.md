# VIGEX, the Blue SOC: CNC 411 defence pipeline

Reads FortiGate, Cisco, Suricata, Windows/AD and Linux logs, detects attacks with rules and machine learning,
explains each alert, and contains threats behind a safety gate. Lab use only.

**Containment is simulated unless you connect a lab machine.** By default the system prints the vendor calls it would make. On the lab VM it can block an address or isolate the
machine for real, after a person approves (see [Real containment](#real-containment)).
Virtual patches are real, but only on the lab WAF in this repository.

```
logs -> normalize.py -> detect.py -> pipeline.py -> soar.py -> GRC record (or out/outbox.jsonl)
         one schema     rules + ML    incidents     gate
                        + SHAP        + triage.py   + audit
```

## Run

```sh
pip install -r requirements.txt
python3 -m blue.demo        # three multi-stage attacks mixed with normal activity
python3 -m blue.evaluate    # confusion matrix, threshold sweep, unseen variants; run both after changing detection, the screen shows the results
python3 -m blue.evaluate_slow   # attacks spread over hours
python3 -m blue.evaluate_recorded   # Windows attacks recorded by others (data/recorded)
python3 -m lab.score_auth       # diagnostic on a separate labelled logon dataset, if present
python3 -m lab.patch_demo       # patch Red's findings and re-test; add --serve for the screen
./check.sh                  # everything, in parallel

cp .env.example .env        # fill in BLUE_INGEST_TOKEN
python3 -m blue.analysts password "Your Name"   # once per analyst. "Dana Reed" signs in as dana.reed
docker compose up --build   # analyst screen on http://127.0.0.1:8411, API docs at /docs
python3 -m lab.load_demo    # in another terminal: send the demo attacks and mock findings to it
python3 -m lab.attack ad    # or linux | cisco | fortinet: run ONE source's attack now and watch it arrive
```

`lab.attack` runs a single attack from a chosen source on demand, so a reviewer can ask for any one and see Blue aggregate it live: `ad` (Kerberoasting / `ad spray` for password spraying), `linux` (privilege escalation), `cisco` (ARP poisoning), `fortinet` (DNS tunnelling). Blue parses each in its own vendor format, and the *Log sources* and *Incidents* pages update within seconds. The appliance and host telemetry is realistic synthetic data; Suricata's network detection runs on real traffic, and `lab/privesc_demo.py` drives a real Linux escalation on the lab VM.

An analyst route accepts a session, or a personal token for scripts (`python3 -m blue.analysts "Your Name"`).

| Endpoint | Login | Purpose |
|---|---|---|
| `POST /api/v1/events` | ingest | `{"batch_id": "...", "logs": [{"source": "windows", "raw": "..."}]}` |
| `GET /api/v1/incidents` | analyst | Incidents with explanation, brief and actions |
| `POST /api/v1/incidents/{id}/actions/{n}/decision` | analyst | `{"approve": true, "reason": "..."}` |
| `POST /api/v1/incidents/{id}/actions/{n}/release` | analyst | Undo an action: `{"reason": "..."}` |
| `POST /api/v1/findings` | ingest | A verified finding from Red ([format](contracts/findings.schema.json), [examples](data/mock/findings.json)) |
| `POST /api/v1/login` | none | `{"username": "dana.reed", "password": "..."}` opens a session for 12 hours. Five wrong tries block the name for a minute |
| `POST /api/v1/logout` | analyst | End the session |
| `GET /api/v1/me` | analyst | Who is signed in |
| `GET /api/v1/quality` | analyst | Measured detection quality, and whether it still describes the running detector |
| `GET /api/v1/sources` | analyst | Log types and inventory machines, with how much each sent |
| `GET /api/v1/activity` | analyst | The audit log, newest first: `?find=ana&people=true&limit=100` |
| `GET /api/v1/syslog` | analyst | Which devices send logs, when each was last heard, and lines lost |
| `GET /api/v1/findings` | analyst | Findings with patch status and test results |
| `POST /api/v1/findings/{id}/patch` or `/unpatch` | analyst | Patch and re-test, or remove: `{"reason": "..."}` |
| `POST /api/v1/incidents/{id}/summary` | analyst | Ask the local AI model for a summary. Slow |
| `POST /api/v1/incidents/{id}/recover` | analyst | Confirm recovery, which sets MTTR |
| `GET /` | none | Analyst screen. Asks for the username and password |
| `GET /health` | none | Status and audit-chain check |

## Logs straight from devices (syslog)

Register each device in `.env`, restart, and point its syslog at port 5514 (UDP or TCP) of this machine. Everyone else is ignored.

```sh
BLUE_SYSLOG_DEVICES=10.10.0.1=fortigate,10.10.0.2=cisco,192.168.56.20=linux
BLUE_SYSLOG_BIND=192.168.56.1            # the address to listen on with Docker; without Docker: BLUE_SYSLOG_LISTEN=192.168.56.1:5514
lab/forward_logs.sh                      # makes the lab VM send its logs; --remove stops it
```

- **All devices:** set the clock to UTC. Prefer TCP: it loses nothing and its sender address is hard to fake.
- **FortiGate:** the default syslog format. **Cisco:** time stamps with a year (`service timestamps log datetime msec show-timezone year`; ASA: `logging timestamp`), and a host name (`logging origin-id hostname`; ASA: `logging device-id hostname`).
- **Linux:** rsyslog with `RSYSLOG_ForwardFormat`. **Windows:** a forwarder that sends the event XML. Over TCP an event may cover several lines, as new scheduled tasks do; over UDP send one event per message.
  To let Blue see PowerShell code, switch on *Turn on PowerShell Script Block Logging* (Group Policy) and forward event 4104.

## Virtual patches

Red sends a verified finding. After an analyst approves, Blue replays the exploit against the lab app, deploys a rule on the lab WAF, and tests
again. With Docker, in an isolated network:

```sh
BLUE_WAF_TARGETS=merchant-portal=http://waf:8480 docker compose --profile patch up --build
```

## AI summary (optional)

With [Ollama](https://ollama.com) running and a local model pulled, set both variables and restart. A "Write a summary" button then appears on each incident.

```sh
export OLLAMA_URL=http://127.0.0.1:11434 OLLAMA_MODEL=llama3.2:latest
python3 -m lab.try_ai 3      # print a few summaries to read
```

`llama3.2` needs about 2.5 GB of free memory. Inside Docker, `127.0.0.1` is the container itself, so run Blue without Docker for this feature or make Ollama listen on a
private address the container can reach.

### Hosted Qwen instead (synthetic data only)

Fill in `QWEN_BASE_URL`, `QWEN_MODEL` and `QWEN_API_KEY` in `.env` and set `AI_PROVIDER=qwen`. Facts about an incident then go to that service, with addresses and machine
names replaced by stand-ins. Do not use it for real logs: the program cannot tell real data from synthetic. Without `AI_PROVIDER=qwen` nothing is sent, even with a key present.

```sh
set -a; . ./.env; set +a
AI_PROVIDER=qwen python3 -m lab.try_ai 3      # uses your API credit
```

## Saved state

The API keeps incidents, decisions and events in `out/state.db`, so they survive a restart. To start empty, stop the service and move that
file away. The audit log is separate and is kept.

## Trusted domains

If the slow DNS check flags a site you have reviewed, add it to `data/trusted_domains.json` and restart:

```json
[{"domain": "assets.shop.example", "reason": "Shop image host", "reviewed_by": "ana", "reviewed_on": "2026-12-26"}]
```

## Real lab

`lab/create_vm.sh <ubuntu-server.iso>` builds an isolated Ubuntu VM at 192.168.56.20 with auditd rules for cron, systemd, sudo rules, setuid files and outbound connections. `python3 -m lab.collect --since <time>`
pulls its logs and Suricata's, then runs the pipeline on them. Keys and captures stay in git-ignored folders.

`python3 -m lab.privesc_demo` runs a harmless privilege escalation on the VM and checks that it is detected. `python3 -m lab.measure_load` measures what the audit rules cost; auditing is off on the VM for part of that minute.

## Real containment

```sh
lab/install_responder.sh             # once: a restricted account on the lab VM; --remove takes it off again
python3 -m lab.contain_demo          # attack, detect, approve, prove, undo: about two minutes
export BLUE_INGEST_TOKEN=... BLUE_LOGIN_1=...   # both as in .env
python3 -m lab.contain_demo --serve  # the same attack, but you decide on the analyst screen (add --port 8498 if 8411 is taken)
```

For the normal service, set `BLUE_RESPONDERS=recon-db=192.168.56.20` and give that asset the same address in `data/assets.json`. Run Blue without Docker for this: its image has no SSH client.
The demo needs the image from `docker compose build` for its attacker.

Course report: [report/CNC411_Report.pdf](report/CNC411_Report.pdf), built by `python3 report/build.py` from the latest evaluation.

Design answers: [docs/DECISIONS.md](docs/DECISIONS.md). What is done and missing: [docs/STATUS.md](docs/STATUS.md).
