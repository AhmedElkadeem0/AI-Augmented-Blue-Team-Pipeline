"""Keeps events, incidents and batch results on disk, so that a restart continues where the service stopped.

One SQLite file, one transaction per batch or decision: after a crash the file holds all of it or none of it.
"""
import json
import sqlite3
from dataclasses import asdict
from pathlib import Path

from .normalize import Event
from .soar import Action

VERSION = 1


class Store:
    def __init__(self, path):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch(mode=0o600)      # it holds raw logs
        self.db = sqlite3.connect(path, timeout=2, check_same_thread=False)      # the API lock allows one caller at a time
        try:
            self.db.execute("PRAGMA locking_mode=EXCLUSIVE")        # two services on one file would overwrite each other
            self.db.execute("BEGIN EXCLUSIVE")
            found = self.db.execute("PRAGMA user_version").fetchone()[0]
            if found not in (0, VERSION):
                raise RuntimeError(f"{path} was written by another version ({found}, expected {VERSION}). Move it away to start empty.")
            self.db.execute("CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, ts REAL NOT NULL, body TEXT NOT NULL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS incidents (id TEXT PRIMARY KEY, body TEXT NOT NULL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS batches (id TEXT PRIMARY KEY, body TEXT NOT NULL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS findings (id TEXT PRIMARY KEY, body TEXT NOT NULL)")
            self.db.execute(f"PRAGMA user_version={VERSION}")
            self.db.commit()
        except sqlite3.DatabaseError as error:
            self.db.close()
            why = "is in use by another running service" if "locked" in str(error) else f"cannot be read ({error}). Move it away to start empty"
            raise RuntimeError(f"{path} {why}.") from error
        except RuntimeError:
            self.db.close()
            raise

    def load(self):
        """Return (events, incidents, batches, findings)."""
        rows = lambda sql: self.db.execute(sql).fetchall()
        events = [Event(**json.loads(body)) for body, in rows("SELECT body FROM events ORDER BY ts, seq")]
        incidents = {}
        for key, body in rows("SELECT id, body FROM incidents ORDER BY rowid"):
            incidents[key] = json.loads(body)
            incidents[key]["actions"] = [Action(**a) for a in incidents[key]["actions"]]
        table = lambda name: {key: json.loads(body) for key, body in rows(f"SELECT id, body FROM {name} ORDER BY rowid")}
        return events, incidents, table("batches"), table("findings")

    def save(self, incidents, events=(), batch=None, keep=None, findings=()):
        """`batch` is (id, result). `keep` limits the events table to the newest ones."""
        with self.db:      # commits, or rolls back on any error
            self.db.executemany("INSERT INTO events (ts, body) VALUES (?, ?)", [(e.ts, json.dumps(asdict(e))) for e in events])
            self.db.executemany("INSERT INTO incidents VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET body = excluded.body",
                                [(i["id"], json.dumps(i | {"actions": [asdict(a) for a in i["actions"]]})) for i in incidents])
            self.db.executemany("INSERT INTO findings VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET body = excluded.body",
                                [(f["finding"]["finding_id"], json.dumps(f)) for f in findings])
            if batch:
                self.db.execute("INSERT INTO batches VALUES (?, ?)", (batch[0], json.dumps(batch[1])))
            if keep is not None:
                self.db.execute("DELETE FROM events WHERE seq NOT IN (SELECT seq FROM events ORDER BY ts DESC, seq DESC LIMIT ?)", (keep,))

    def close(self):
        self.db.close()
