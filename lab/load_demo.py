"""Send the demo attacks and Red's mock findings to a running Blue service. Run: python3 -m lab.load_demo [http://127.0.0.1:8411]

Reads the ingest token from the environment or .env. Running it twice adds nothing.
"""
import json
import os
import sys
from pathlib import Path

import httpx

from blue.demo import RUN
from blue.simulate import scenarios

ROOT = Path(__file__).parents[1]


def token():
    if value := os.getenv("BLUE_INGEST_TOKEN"):
        return value
    for line in (ROOT / ".env").read_text().splitlines():
        if line.startswith("BLUE_INGEST_TOKEN="):
            return line.split("=", 1)[1].strip().strip("'\"")
    raise SystemExit("BLUE_INGEST_TOKEN is not set in .env")


def main():
    url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8411"
    attacks, noise = scenarios()
    logs = noise + [(s, f"{raw} X-Exercise-Run-ID={RUN}") for group in attacks.values() for s, raw in group]
    with httpx.Client(base_url=url, headers={"Authorization": f"Bearer {token()}"}, timeout=60) as c:
        try:
            r = c.post("/api/v1/events", json={"batch_id": "demo-1", "logs": [{"source": s, "raw": raw} for s, raw in logs]}).raise_for_status().json()
            findings = [c.post("/api/v1/findings", json=f).raise_for_status().json() for f in json.loads((ROOT / "data/mock/findings.json").read_text())]
        except httpx.HTTPStatusError as error:
            raise SystemExit(f"Blue refused: {error.response.status_code} {error.response.text[:300]}")
        except httpx.TransportError:
            raise SystemExit(f"Blue does not answer at {url}. Is it running, and has it finished training?")
    print(f"{r['accepted']} logs accepted, {len(set(r['incidents']))} incidents, {len(findings)} findings from Red")


if __name__ == "__main__":
    main()
