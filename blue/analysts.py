"""Who is signed in. Each analyst has their own login, so the name in the audit log comes from the login and is never typed.

  python3 -m blue.analysts password "Full Name"   the password for the screen. "Dana Reed" signs in as dana.reed
  python3 -m blue.analysts "Full Name"            a token for scripts that call the API, shown once

Both write one line to .env. It holds only a hash or a fingerprint, so .env cannot be used to sign in as someone else.
To remove a person, delete their lines. Restart Blue after any change.
"""
import hashlib
import hmac
import os
import re
import secrets
import sys
import unicodedata
from pathlib import Path

from . import signin

ENV = Path(__file__).parents[1] / ".env"
LINE, LOGIN, NAME, PRINT = re.compile(r"BLUE_ANALYST_\d+"), re.compile(r"BLUE_LOGIN_\d+"), re.compile(r"[^\W_][\w .'-]{0,59}"), re.compile(r"[0-9a-f]{64}")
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


def passwords(env=None):
    """{user name: (name, password record)} for the screen. A mistake stops the start."""
    env, found = os.environ if env is None else env, {}
    for key in sorted(k for k in env if LOGIN.fullmatch(k) and env[k]):
        name, _, record = env[key].rpartition(":")
        if not signin.RECORD.fullmatch(record):
            raise RuntimeError(f"{key} must be name:hash, as written by python3 -m blue.analysts password")
        try:
            name = clean(name)
        except ValueError as error:
            raise RuntimeError(f"{key}: {error}") from None
        if signin.username(name) in found:
            raise RuntimeError(f"{key}: another analyst already signs in as {signin.username(name)}")
        found[signin.username(name)] = name, record
    return found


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
    logins = passwords(env)
    if not people and not logins and env.get("BLUE_ANALYST_TOKEN"):      # once anyone has a personal login, the shared one is off
        people[digest(env["BLUE_ANALYST_TOKEN"])] = SHARED
    if not people and not logins or not env.get("BLUE_INGEST_TOKEN"):
        raise RuntimeError("Set BLUE_INGEST_TOKEN, and add an analyst with python3 -m blue.analysts password \"Name\"")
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


def set_password(name, password, path=ENV):
    """Write or replace the line of this person. Returns the name they sign in with."""
    name, record, text = clean(name), signin.protect(password), path.read_text() if path.exists() else ""
    lines, number = text.splitlines(), 0
    for n, line in enumerate(lines):
        key, _, value = line.partition("=")
        if not LOGIN.fullmatch(key):
            continue
        number, known = max(number, int(key.rsplit("_", 1)[1])), value.rpartition(":")[0]
        if signin.username(known) == signin.username(name):
            if known != name:
                raise ValueError(f"{known} already signs in as {signin.username(name)}")
            lines[n] = f"{key}={name}:{record}"
            break
    else:
        lines.append(f"BLUE_LOGIN_{number + 1}={name}:{record}")
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write("\n".join(lines) + "\n")
    path.chmod(0o600)      # an older file may have been readable by others
    return signin.username(name)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "password":
        try:
            print(f"Saved. The user name is {set_password(sys.argv[2], signin.ask(clean(sys.argv[2])))}. Restart Blue.")
        except ValueError as error:
            raise SystemExit(f"Not saved: {error}.")
        return
    if len(sys.argv) != 2 or sys.argv[1].startswith("-") or sys.argv[1] == "password":
        raise SystemExit(__doc__)
    try:
        token = add(sys.argv[1])
    except ValueError as error:
        raise SystemExit(f"Not added: {error}.")
    print(f"Token for {clean(sys.argv[1])}, shown only this once:\n\n  {token}\n\nIt is for scripts; the screen asks for a password. Restart Blue. The shared BLUE_ANALYST_TOKEN no longer works.")


if __name__ == "__main__":
    main()
