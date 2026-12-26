"""Who is signed in. Each analyst has their own token, so the name in the audit log comes from the token and is never typed.

Add a person: python3 -m blue.analysts "Full Name"
It adds one line to .env and shows the token once. Only a fingerprint is stored, so .env cannot be used to sign in as someone else.
To remove a person or replace a lost token, delete their line. Restart Blue after any change.
"""
import hashlib
import hmac
import os
import re
import secrets
import sys
import unicodedata
from pathlib import Path

ENV = Path(__file__).parents[1] / ".env"
LINE, NAME, PRINT = re.compile(r"BLUE_ANALYST_\d+"), re.compile(r"[^\W_][\w .'-]{0,59}"), re.compile(r"[0-9a-f]{64}")
SHARED = "Shared login"      # nobody in particular
RESERVED = {SHARED.casefold(), "re-test", "blue"}      # names Blue itself writes in the audit log


def digest(token):
    # The tokens are 32 random bytes, so a plain hash cannot be guessed back. Passwords people choose would need a slow one.
    return hashlib.sha256(token.encode()).hexdigest()


def clean(name):
    name = " ".join(unicodedata.normalize("NFKC", name).split())
    if not NAME.fullmatch(name):
        raise ValueError("a name has 1 to 60 letters, digits, spaces, or . ' -")
    if name.casefold() in RESERVED:
        raise ValueError(f"{name!r} is a name that Blue uses itself")
    return name


def load(env=None):
    """{fingerprint: name}. A mistake stops the start, so that nobody is silently locked out or let in."""
    env, people = os.environ if env is None else env, {}
    for key in sorted(k for k in env if LINE.fullmatch(k) and env[k]):
        name, _, mark = env[key].rpartition(":")
        if not PRINT.fullmatch(mark):
            raise RuntimeError(f"{key} must be name:fingerprint, as written by python3 -m blue.analysts")
        try:
            name = clean(name)
        except ValueError as error:
            raise RuntimeError(f"{key}: {error}") from None
        if mark in people or name.casefold() in {n.casefold() for n in people.values()}:
            raise RuntimeError(f"{key}: this name or token is already used by another analyst")
        people[mark] = name
    if not people and env.get("BLUE_ANALYST_TOKEN"):      # once anyone has a personal login, the shared one is off
        people[digest(env["BLUE_ANALYST_TOKEN"])] = SHARED
    if not people or not env.get("BLUE_INGEST_TOKEN"):
        raise RuntimeError("Set BLUE_INGEST_TOKEN, and add an analyst with python3 -m blue.analysts \"Name\" (or set BLUE_ANALYST_TOKEN)")
    if digest(env["BLUE_INGEST_TOKEN"]) in people:
        raise RuntimeError("BLUE_INGEST_TOKEN must differ from every analyst's token: log senders must not be able to approve actions")
    return people


def who(token, people):
    """The name this token belongs to, or None."""
    mark, found = digest(token), None
    for known, name in people.items():
        if hmac.compare_digest(mark, known):
            found = name
    return found


def add(name, path=ENV):
    """Write one line to `path` and return the new token, which is stored nowhere."""
    name, text = clean(name), path.read_text() if path.exists() else ""
    used = dict(line.split("=", 1) for line in text.splitlines() if re.match(r"BLUE_ANALYST_\d+=", line))
    if name.casefold() in {v.rpartition(":")[0].casefold() for v in used.values()}:
        raise ValueError(f"{name} already has a login. To replace it, delete their line in {path.name} first")
    token, number = secrets.token_urlsafe(32), max((int(k.rsplit("_", 1)[1]) for k in used), default=0) + 1
    if not path.exists():
        path.touch(mode=0o600)
    with path.open("a") as f:
        f.write(("" if not text or text.endswith("\n") else "\n") + f"BLUE_ANALYST_{number}={name}:{digest(token)}\n")
    return token


def main():
    if len(sys.argv) != 2 or sys.argv[1].startswith("-"):
        raise SystemExit(__doc__)
    try:
        token = add(sys.argv[1])
    except ValueError as error:
        raise SystemExit(f"Not added: {error}.")
    print(f"Token for {clean(sys.argv[1])}, shown only this once:\n\n  {token}\n\nGive it to them privately, then restart Blue. The shared BLUE_ANALYST_TOKEN no longer works.")


if __name__ == "__main__":
    main()
