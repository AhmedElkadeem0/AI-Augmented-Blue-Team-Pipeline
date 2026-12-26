"""M06-04: an optional AI summary of one incident, written by a language model when an analyst asks for it.

The model is a local one in Ollama. A hosted Qwen model can be chosen instead, for synthetic data only; it gets stand-ins
for every address and machine name.

The model gets a short list of facts, never logs or text an attacker can choose. Its answer is checked against those
facts and thrown away if it does not match. It has no influence on detection, containment or the record sent to GRC.
"""
import hashlib
import ipaddress
import os
import re
from typing import NamedTuple
from urllib.parse import urlsplit

import httpx

from .triage import KB

TIMEOUT, TRIES, LONGEST = 120, 2, 600
LOCAL_NAMES = {"localhost", "host.docker.internal", "ollama"}
SYSTEM = """You write short incident summaries for security analysts. Use only the facts you are given. Write two plain sentences in normal prose, with no list and no headings. The activity came FROM the source and was directed AT the target. Do not say whether the attack succeeded, how long it lasted, what the attacker wanted, or what was done about it. Do not interpret or draw conclusions.

Example facts:
- The activity came from 192.0.2.7.
- The target is files01, a criticality tier 2 asset.
- The verdict is uncertain, so a person must decide whether this is an attack.
- Matching attack techniques: Password Guessing, Cron Persistence.
- Cron was modified in a remote session that followed failed logons.

Example summary: Activity from 192.0.2.7 against files01 matches password guessing and cron persistence: cron was modified in a remote session that followed failed logons. The verdict is uncertain, so a person must decide whether this is an attack."""
WORDS = {w: str(n) for n, w in enumerate("two three four five six seven eight nine ten eleven twelve".split(), 2)}
# Claims that sound natural in a summary but need a fact behind them. A small model adds these on its own.
CLAIMS = re.compile(r"\b(block\w*|contain(?:ed|ment)|isolat\w*|stopp\w*|prevent\w*|mitigat\w*|resolv\w*|disconnect\w*|patched|stole\w*|exfiltrat\w*|leak\w*|breach\w*|encrypt\w*|"
                    r"suggest\w*|indicat\w*|impl(?:y|ies|ying)|coordinated|sophisticated|vulnerabilit\w*|motiv\w*|inten[dt]\w*|in order to|successful\w*|gained|"
                    r"ransom\w*|malware|virus|extended|prolonged|hours?|days?|weeks?|months?|insider|state-sponsored|hackers?|group|no (?:impact|damage)|harmless|false (?:alarm|positive))\b", re.I)
HEDGE = re.compile(r"\b(may|might|could|possibl\w*|suspect\w*|uncertain\w*|(?:person|analyst|human) (?:must|should|needs to) (?:decide|review)|unclear|unconfirmed|not (?:yet )?(?:certain|confirmed)|potential\w*|appears?|needs? (?:a )?(?:human|person|review|decision))\b", re.I)


class Unusable(Exception):
    """The model could not be reached or its answer failed the check. The message is for the analyst."""


class Provider(NamedTuple):
    url: str
    model: str
    outside: str | None      # the outside service that receives the facts, or None for a local model


def configured():
    """The chosen provider, or None when the feature is off. A setting that could send lab data out by mistake stops startup."""
    choice = os.getenv("AI_PROVIDER", "") or "ollama"
    if choice == "qwen":
        return qwen()
    if choice != "ollama":
        raise RuntimeError("AI_PROVIDER must be ollama, qwen or empty")
    url, model = os.getenv("OLLAMA_URL", "").rstrip("/"), os.getenv("OLLAMA_MODEL", "")
    if not (url and model):
        return None
    host = urlsplit(url).hostname or ""
    try:
        ip = ipaddress.ip_address(host)
        local = ip.is_loopback or ip.is_private and not ip.is_unspecified
    except ValueError:
        local = host in LOCAL_NAMES
    if not local or urlsplit(url).scheme not in ("http", "https"):
        raise RuntimeError(f"OLLAMA_URL must point to this machine or a private address, not {host or url!r}")
    if model.lower().endswith("cloud"):
        raise RuntimeError(f"OLLAMA_MODEL {model} runs on Ollama's servers, not here. Choose a local model")
    return Provider(url, model, None)


def qwen():
    """Hosted Qwen through its OpenAI-compatible API. Only for synthetic data. No message here may contain the key."""
    url, model = os.getenv("QWEN_BASE_URL", "").strip().rstrip("/"), os.getenv("QWEN_MODEL", "").strip()
    if not (url and model and os.getenv("QWEN_API_KEY", "").strip()):
        raise RuntimeError("AI_PROVIDER=qwen needs QWEN_BASE_URL, QWEN_MODEL and QWEN_API_KEY")
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise RuntimeError("QWEN_BASE_URL must be a plain https address without a key or other parameters in it")
    return Provider(url.removesuffix("/chat/completions"), model, parts.hostname)


ADDRESS = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w]|\.\d)|(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])", re.I)
STAND_IN = re.compile(r"\bMACHINE-([A-Z]\b)?", re.I)


def disguise(lines, names):
    """{real name: stand-in} for every address and machine in the facts. `names` are the names in the asset list."""
    text = "\n".join(lines)
    source = lines[0].removeprefix("The activity came from ").rstrip(".")
    found = [source, source.removeprefix("host:"), *ADDRESS.findall(text)]
    found += [x for line in lines if re.search(r" -> |logged on to \d+ machines", line) for x in re.split(r" -> |, ", re.sub(r", over [\d.]+ hours\.$", "", line.partition(": ")[2])) if x]
    found += [n for n in names if swap(n, "", text) != text]
    found = list(dict.fromkeys(x.lower() for x in found))
    if len(found) > 26:
        raise Unusable("the incident involves too many machines to disguise")
    return dict(zip(found, (f"MACHINE-{chr(65 + n)}" for n in range(26))))


def swap(name, stand_in, text):
    return re.sub(rf"(?<![\w-]){re.escape(name)}(?![\w-]|\.\w)", stand_in, text, flags=re.I)


def hide(text, names):
    for name in sorted(names, key=len, reverse=True):
        text = swap(name, names[name], text)
    if ADDRESS.search(text):
        raise Unusable("an address could not be disguised, so nothing was sent")
    return text


def reveal(text, names):
    real = {v: k for k, v in names.items()}
    return STAND_IN.sub(lambda m: real.get(m[0].upper(), m[0]), text)


def safe(name):
    """A machine or account name without spaces or symbols, so that it cannot carry an instruction."""
    return re.sub(r"[^\w.:-]", "", str(name))[:64] or "unknown"


def facts(incident):
    """`incident["facts"]` comes from detect.py and slow.py, which leave out alert titles, domain names and other text an attacker can choose."""
    asset = incident["asset"]
    names = {k["id"]: k["name"] for k in KB}
    out = [f"The activity came from {safe(incident['actor'])}.",
           f"The target is {asset['asset_id']}, a criticality tier {asset['criticality_tier']} asset." if asset else "The target is not in the asset list.",
           "The verdict is malicious." if incident["label"] == "malicious" else "The verdict is uncertain, so a person must decide whether this is an attack."]
    if incident["techniques"]:
        out.append("Matching attack techniques: " + ", ".join(names.get(t, t) for t in incident["techniques"]) + ".")
    out += [x[0].upper() + x[1:] + "." for x in incident.get("facts", [])[:8]]
    return out


def digest(lines):
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()[:16]


def numbers(text):
    text = re.sub(r"[a-z]+", lambda m: WORDS.get(m[0], m[0]), text.lower())
    return {n.rstrip(".,") for n in re.findall(r"\d[\d.,]*", text)}


def problem(text, lines):
    """Why the answer must not be shown, or None. This catches invented details, not every wrong sentence."""
    known = " ".join(lines)
    if not text or len(text) > LONGEST or not text.isprintable():
        return "it was empty, too long or not plain text"
    if extra := sorted(numbers(text) - numbers(known)):
        return f"it contains a number that is not in the facts ({extra[0]})"
    source = lines[0].removeprefix("The activity came from ").rstrip(".")
    if source.lower() not in text.lower():
        return "it does not name the source"
    target = re.match(r"The target is ([^ ,]+), ", lines[1])
    if target and target[1].lower() not in text.lower():
        return "it does not name the target"
    aimed = r"(?:access\w*|target\w*|against|into|onto|on|to|at|compromis\w*|attack(?:ed|ing))(?: (?:the|a|an|host|machine|system|asset|address|ip|server|is|was))*,? "
    if re.search(rf"\b{aimed}{re.escape(source)}(?![\w.-]*\w)", text, re.I) or target and re.search(
            rf"\b(?:from|by|source)(?: (?:the|a|host|machine|system|asset|server|is|was))*:? {re.escape(target[1])}(?![\w-])", text, re.I):
        return "it confuses the source with the target"
    if re.search(r"\b(?:source|target|verdict|facts?|summary)\b[^.:]{0,20}:", text, re.I):
        return "it is a list instead of a summary"
    if claim := next((m[0] for m in CLAIMS.finditer(text) if m[0].lower() not in known.lower()), None):
        return f"it makes a claim that is not in the facts ({claim})"
    if other := next((k["name"] for k in KB if k["name"].lower() in text.lower() and k["name"].lower() not in known.lower()), None):
        return f"it names a technique that was not detected ({other})"
    if "uncertain" in lines[2] and not HEDGE.search(text):
        return "it presents an uncertain verdict as certain"
    return None


def ask(provider, prompt, n):
    """One request. Returns the raw answer."""
    if provider.outside:
        body = {"model": provider.model, "stream": False, "temperature": 0.4 if n else 0, "max_tokens": 2000,      # Qwen thinks before it answers, and that counts too
                "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}]}
        if provider.outside.endswith("aliyuncs.com"):      # Alibaba's own switch: some Qwen models refuse to answer without it
            body["enable_thinking"] = False
        r = httpx.post(f"{provider.url}/chat/completions", timeout=60, trust_env=False, follow_redirects=False, json=body,
                       headers={"Authorization": f"Bearer {os.environ['QWEN_API_KEY'].strip()}"})
        if why := {401: "the service refused the API key", 403: "the service refused the API key", 404: "the service does not know this address or model",
                   429: "the service's usage limit was reached"}.get(r.status_code):
            raise Unusable(why)
        if not r.is_success:
            raise Unusable(f"the service returned an error ({r.status_code})")
        choice = r.json()["choices"][0]
        if choice.get("finish_reason") == "length":
            raise Unusable("the model reached its length limit before it finished")
        return re.sub(r"<think>.*?</think>", "", choice["message"]["content"], flags=re.S)
    r = httpx.post(f"{provider.url}/api/generate", timeout=TIMEOUT, trust_env=False, json={
        "model": provider.model, "stream": False, "system": SYSTEM, "prompt": prompt, "keep_alive": "2m",
        "options": {"temperature": 0.4 if n else 0, "seed": n + 1, "num_predict": 120, "num_ctx": 2048}})
    r.raise_for_status()
    return r.json()["response"]


def write(lines, names=(), provider=None):
    """Return the checked text. Takes up to a few minutes on a CPU, so never call this while holding the pipeline lock."""
    provider = provider or configured()
    stand_ins = disguise(lines, names) if provider.outside else {}
    prompt, why = "Facts:\n" + "\n".join(f"- {x}" for x in lines) + "\n\nSummary:", ""
    for n in range(TRIES):
        full = prompt + (f"\n\nYour last summary was refused because {why}. Write a corrected one.\n\nSummary:" if why else "")
        try:
            text = " ".join(ask(provider, hide(full, stand_ins) if provider.outside else full, n).split())
        except httpx.TimeoutException as error:
            raise Unusable("the model took too long") from error
        except (httpx.HTTPError, KeyError, ValueError, AttributeError, TypeError, IndexError) as error:
            raise Unusable("the model could not be reached or gave no answer") from error
        text = reveal(text, stand_ins)
        why = "it names a machine that is not in the facts" if provider.outside and STAND_IN.search(text) else problem(text, lines)
        if not why:
            return text
    raise Unusable(f"the model's text was thrown away because {why}")
