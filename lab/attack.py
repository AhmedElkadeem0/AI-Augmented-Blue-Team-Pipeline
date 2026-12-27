"""Run one attack from a chosen source and send it to a running Blue, live.

Run: python3 -m lab.attack <ad|linux|cisco|fortinet> [spray] [http://127.0.0.1:8411]

This is for a demonstration: pick a source and Blue receives that vendor's own log
format, normalizes it with that vendor's parser, detects the attack, explains it, and
proposes containment. It shows that Blue aggregates many sources on demand, one at a
time, not only a batch loaded once. The logs are realistic synthetic telemetry for the
appliances and hosts a student lab cannot own; Suricata's network detection runs on
real traffic, and the Linux path can be driven for real with lab/privesc_demo.py.
"""
import random
import sys
import time
import uuid

import httpx

from blue.simulate import benign, malicious
from lab.load_demo import token

# Friendly source name -> the attack kind in blue.simulate, and a label for the operator.
KIND = {"ad": "roast", "windows": "roast", "kerberoast": "roast", "spray": "spray",
        "linux": "linux", "privesc": "linux",
        "cisco": "arp", "arp": "arp",
        "fortinet": "tunnel", "dns": "tunnel"}
LABEL = {"roast": "Windows / Active Directory  —  Kerberoasting (T1558.003)",
         "spray": "Windows / Active Directory  —  password spraying (T1110.003)",
         "linux": "Linux endpoint  —  privilege escalation and persistence (T1053 / T1548)",
         "arp": "Cisco switch  —  ARP cache poisoning (T1557.002)",
         "tunnel": "FortiGate firewall  —  DNS tunnelling (T1071.004)"}


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("http")]
    url = next((a for a in sys.argv[1:] if a.startswith("http")), "http://127.0.0.1:8411")
    name = (args[0].lower() if args else "")
    if name not in KIND:
        raise SystemExit(f"Pick a source: {', '.join(sorted(set(KIND)))}.  Example: python3 -m lab.attack ad")
    kind = "spray" if (len(args) > 1 and args[1].lower() == "spray" and name in ("ad", "windows")) else KIND[name]

    r = random.Random()
    now = time.time()
    ip = f"10.20.{r.randint(1, 250)}.{r.randint(2, 250)}"      # the attacker's address, shown as the incident's source
    _, attack = malicious(r, now, ip, kind)
    noise = [log for i in range(4) for log in benign(r, now, f"10.20.9.{10 + i}")[1]]      # ordinary activity around it
    logs = noise + attack
    r.shuffle(logs)

    print(f"Source:  {LABEL[kind]}")
    print(f"Sending {len(attack)} attack events from {ip}, mixed with {len(noise)} benign events, to Blue at {url} ...")
    with httpx.Client(base_url=url, headers={"Authorization": f"Bearer {token()}"}, timeout=60) as c:
        try:
            resp = c.post("/api/v1/events", json={"batch_id": f"live-{uuid.uuid4()}",
                          "logs": [{"source": s, "raw": raw} for s, raw in logs]}).raise_for_status().json()
        except httpx.HTTPStatusError as error:
            raise SystemExit(f"Blue refused: {error.response.status_code} {error.response.text[:300]}")
        except httpx.TransportError:
            raise SystemExit(f"Blue does not answer at {url}. Is it running, and has it finished training?")
    print(f"{resp['accepted']} events accepted, {len(resp.get('rejected', []))} rejected, "
          f"{len(set(resp.get('incidents', [])))} incident(s) raised.")
    print("In VIGEX: 'Log sources' shows this vendor's count rise, and 'Incidents' shows the new, explained, contained incident.")


if __name__ == "__main__":
    main()
