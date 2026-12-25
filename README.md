# Blue SOC: CNC 411 defence pipeline

Reads FortiGate, Cisco, Suricata, Windows/AD and Linux logs, detects attacks with rules and machine learning,
explains each alert, and contains threats behind a safety gate. Lab use only.

**Containment is simulated.** The system prints the vendor calls it would make. No device is changed.

```
logs -> normalize.py -> detect.py -> pipeline.py -> soar.py -> GRC record (or out/outbox.jsonl)
         one schema     rules + ML    incidents     gate
                        + SHAP        + triage.py   + audit
```

## Run

```sh
pip install -r requirements.txt
python3 -m blue.demo        # three multi-stage attacks mixed with normal activity
python3 -m blue.evaluate    # confusion matrix, threshold sweep, unseen variants
python3 -m blue.evaluate_slow   # attacks spread over hours
./check.sh                  # everything, in parallel

cp .env.example .env        # fill in both tokens
docker compose up --build   # analyst screen on http://127.0.0.1:8411, API docs at /docs
```

| Endpoint | Token | Purpose |
|---|---|---|
| `POST /api/v1/events` | ingest | `{"batch_id": "...", "logs": [{"source": "windows", "raw": "..."}]}` |
| `GET /api/v1/incidents` | analyst | Incidents with explanation, brief and actions |
| `POST /api/v1/incidents/{id}/actions/{n}/decision` | analyst | `{"approve": true, "analyst": "...", "reason": "..."}` |
| `POST /api/v1/incidents/{id}/actions/{n}/release` | analyst | Undo an action: `{"analyst": "...", "reason": "..."}` |
| `GET /` | none | Analyst screen. Asks for the analyst token |
| `GET /health` | none | Status and audit-chain check |

## Saved state

The API keeps incidents, decisions and events in `out/state.db`, so they survive a restart. To start empty, stop the service and move that
file away. The audit log is separate and is kept.

## Trusted domains

If the slow DNS check flags a site you have reviewed, add it to `data/trusted_domains.json` and restart:

```json
[{"domain": "assets.shop.example", "reason": "Shop image host", "reviewed_by": "ana", "reviewed_on": "2026-12-26"}]
```

## Real lab

`lab/create_vm.sh <ubuntu-server.iso>` builds an isolated Ubuntu VM at 192.168.56.20 with auditd. `python3 -m lab.collect --since <time>`
pulls its logs and Suricata's, then runs the pipeline on them. Keys and captures stay in git-ignored folders.

Design answers: [docs/DECISIONS.md](docs/DECISIONS.md). What is done and missing: [docs/STATUS.md](docs/STATUS.md).
