"""M06-04: retrieve ATT&CK notes and write a short analyst brief.

The brief is built from facts. A local Ollama model may add a summary, which is
labelled AI-generated and has no influence on detection or containment. It
never receives raw log text, since an attacker controls that text.
"""
import json
import os
from pathlib import Path

import httpx
from sklearn.feature_extraction.text import TfidfVectorizer

KB = json.loads((Path(__file__).parents[1] / "data/attack_kb.json").read_text())
_vector = TfidfVectorizer().fit([k["text"] for k in KB])
_matrix = _vector.transform([k["text"] for k in KB])


def retrieve(techniques, text):
    exact = [k for k in KB if k["id"] in techniques]
    if exact:
        return exact
    scores = (_matrix @ _vector.transform([text]).T).toarray().ravel()
    return [KB[scores.argmax()]] if scores.max() > 0.1 else []


def brief(techniques, explanation, asset, actor):
    notes = retrieve(techniques, " ".join(f["meaning"] for f in explanation["features"]))
    where = f"{asset['asset_id']} (Tier {asset['criticality_tier']}, MTD {asset['mtd_minutes']} min)" if asset else "an unresolved asset"
    text = f"{' then '.join(n['name'] for n in notes) or 'Unclassified activity'} from {actor} against {where}. {explanation['reasoning']}"
    return {"summary": text, "next_steps": [n["next"] for n in notes],
            "attack": [{"id": n["id"], "name": n["name"]} for n in notes], "ai_narrative": narrative(text)}


def narrative(text):
    url, model = os.getenv("OLLAMA_URL"), os.getenv("OLLAMA_MODEL")
    if not (url and model):
        return None
    try:
        r = httpx.post(f"{url}/api/generate", timeout=30, json={"model": model, "stream": False,
                       "prompt": "Summarise this security incident in two plain sentences. Add no facts.\n\n" + text})
        r.raise_for_status()
        return {"label": "AI-generated, not verified", "model": model, "text": r.json()["response"].strip()}
    except (httpx.HTTPError, KeyError, ValueError):
        return None
