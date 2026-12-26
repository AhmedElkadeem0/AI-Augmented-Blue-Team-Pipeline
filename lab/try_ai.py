"""Print AI summaries of synthetic incidents from the configured model, to be read by a person.

Usage: OLLAMA_URL=http://127.0.0.1:11434 OLLAMA_MODEL=llama3.2:latest python3 -m lab.try_ai [how many] [first]
For hosted Qwen, fill in .env, then: set -a; . ./.env; set +a; AI_PROVIDER=qwen python3 -m lab.try_ai
"""
import random
import sys
import tempfile
import time

from blue import narrate, simulate as s
from blue.pipeline import Pipeline, load_assets, train


def main(count=3, first=0):
    p = Pipeline(train(), load_assets(), tempfile.mkdtemp())
    if not p.ai:
        sys.exit("Set OLLAMA_URL and OLLAMA_MODEL first, or AI_PROVIDER=qwen and its settings.")
    print(f"Model: {p.ai.model}, {'sent to ' + p.ai.outside if p.ai.outside else 'local'}")
    p.ingest(s.campaign(random.Random(1), s.START + 9e5, "10.20.0.9", "lateral"))
    p.ingest(s.campaign(random.Random(1), s.START + 2e6, "10.20.4.44", "slow_tunnel"))
    for n, kind in enumerate(("spray", "shell", "winpersist", "roast", "arp", "tunnel", "linux")):
        p.ingest(next(iter(s.dataset(70 + n, 1, [kind])))[2])
    kept, chosen = 0, list(p.incidents.values())[first:first + count]
    for i in chosen:
        lines, start = narrate.facts(i), time.time()
        print("\n".join(["", *lines]))
        try:
            print("AI:", narrate.write(lines, p.lookup, p.ai))
            kept += 1
        except narrate.Unusable as error:
            print("REFUSED:", error)
        print(f"({time.time() - start:.0f} s)", flush=True)
    print(f"\n{kept} of {len(chosen)} accepted by the check. Read them: the check cannot prove that a sentence is true.")


if __name__ == "__main__":
    main(*map(int, sys.argv[1:]))
