"""Local HTTP API. Run: uvicorn blue.api:app --host 127.0.0.1 --port 8411"""
import hmac
import os
from contextlib import asynccontextmanager
from pathlib import Path
from threading import Event, Lock, Thread
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.concurrency import run_in_threadpool
from fastapi.staticfiles import StaticFiles
from jsonschema import ValidationError
from pydantic import BaseModel, Field

from . import narrate, quality, syslog
from .pipeline import Pipeline, load_assets, train

lock, writing, state = Lock(), Lock(), {}      # `writing`: one AI summary at a time, since the model takes most of the CPU


def watch(p, stop, every=15):
    """Ask the real machines regularly whether they still enforce what we recorded."""
    while True:
        answer = p.ask_devices()
        with lock:
            if stop.is_set():
                return
            try:
                p.check_devices(answer)
            except Exception as error:      # keep watching: a dead watcher would leave stale claims on the screen
                p.audit.write("device_check_failed", error=type(error).__name__)
        if stop.wait(every):
            return


@asynccontextmanager
async def start(app):
    if not (os.getenv("BLUE_ANALYST_TOKEN") and os.getenv("BLUE_INGEST_TOKEN")):
        raise RuntimeError("Set BLUE_ANALYST_TOKEN and BLUE_INGEST_TOKEN")
    state["pipeline"] = Pipeline(train(), load_assets(), persist=True)
    stop = Event()
    if state["pipeline"].soar.devices:
        Thread(target=watch, args=(state["pipeline"], stop), daemon=True).start()

    def ingest(logs):
        with lock:
            return state["pipeline"].ingest(logs)
    state["syslog"] = syslog.start(ingest)
    yield
    if state["syslog"]:
        await run_in_threadpool(state["syslog"].stop)
    stop.set()
    if state["pipeline"].store:
        state["pipeline"].store.close()


app = FastAPI(title="Blue SOC (CNC 411)", lifespan=start)


class Screen(StaticFiles):
    """The analyst screen. It may load and contact only this server, and no other site may frame it."""
    async def get_response(self, path, scope):
        r = await super().get_response(path, scope)
        r.headers.update({"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src data:; "
                          "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
                          "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-cache"})
        return r


def needs(variable):
    def check(authorization: str = Header("")):
        if not hmac.compare_digest(authorization.encode(), f"Bearer {os.environ[variable]}".encode()):
            raise HTTPException(401, "wrong or missing token")
    return Depends(check)


class Log(BaseModel):
    source: Literal["suricata", "fortigate", "cisco", "windows", "linux"]
    raw: str = Field(max_length=16384)


class Batch(BaseModel):
    batch_id: str = Field(min_length=1, max_length=100)
    logs: list[Log] = Field(min_length=1, max_length=5000)


class Decision(BaseModel):
    approve: bool
    minutes: int = Field(60, ge=1, le=1440)      # how long a real action lasts
    analyst: str = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=3, max_length=1000)


class Release(BaseModel):
    analyst: str = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=3, max_length=1000)


class Request(BaseModel):
    analyst: str = Field(min_length=1, max_length=100)


@app.get("/health")
def health():
    with lock:       # so that a half-written entry is never read as tampering
        return {"status": "ok", "audit_intact": state["pipeline"].audit.verify()}


@app.post("/api/v1/events", dependencies=[needs("BLUE_INGEST_TOKEN")])
def events(batch: Batch):
    with lock:
        return state["pipeline"].ingest([(x.source, x.raw) for x in batch.logs], batch.batch_id)


@app.get("/api/v1/syslog", dependencies=[needs("BLUE_ANALYST_TOKEN")])
def syslog_status():
    """Which devices send logs, and when each was last heard. A silent device may be broken or switched off by an attacker."""
    return state["syslog"].status() if state["syslog"] else {"devices": []}


@app.get("/api/v1/sources", dependencies=[needs("BLUE_ANALYST_TOKEN")])
def sources():
    """What arrives, by kind of log and by machine."""
    with lock:
        return state["pipeline"].sources()


@app.get("/api/v1/activity", dependencies=[needs("BLUE_ANALYST_TOKEN")])
def activity(find: str = Query("", max_length=200), people: bool = False, limit: int = Query(100, ge=1, le=1000)):
    """The audit log, newest first. Read only: nothing can change or delete an entry here."""
    with lock:
        audit = state["pipeline"].audit
        return audit.read(find, people, limit) | {"intact": audit.verify()}


@app.get("/api/v1/quality", dependencies=[needs("BLUE_ANALYST_TOKEN")])
def detection_quality():
    """What `blue.evaluate` and `blue.evaluate_slow` measured, and whether it still describes the running detector."""
    p = state["pipeline"]
    return quality.report(p.detector, p.soar.auto_confidence)


@app.get("/api/v1/incidents", dependencies=[needs("BLUE_ANALYST_TOKEN")])
def incidents():
    with lock:
        p = state["pipeline"]
        return [p.view(i) for i in p.incidents.values()]


@app.post("/api/v1/incidents/{incident_id}/actions/{index}/decision", dependencies=[needs("BLUE_ANALYST_TOKEN")])
def decide(incident_id: str, index: int, d: Decision):
    return change(incident_id, index, lambda p: p.decide(incident_id, index, d.approve, d.analyst, d.reason, d.minutes))


@app.post("/api/v1/incidents/{incident_id}/actions/{index}/release", dependencies=[needs("BLUE_ANALYST_TOKEN")])
def release(incident_id: str, index: int, d: Release):
    return change(incident_id, index, lambda p: p.release(incident_id, index, d.analyst, d.reason))


@app.post("/api/v1/incidents/{incident_id}/recover", dependencies=[needs("BLUE_ANALYST_TOKEN")])
def recover(incident_id: str, d: Release):
    return change(incident_id, None, lambda p: p.recover(incident_id, d.analyst, d.reason))


@app.post("/api/v1/incidents/{incident_id}/summary", dependencies=[needs("BLUE_ANALYST_TOKEN")])
def summary(incident_id: str, d: Request):
    """Ask the configured model for a summary. The pipeline lock is not held meanwhile, so detection continues."""
    p = state["pipeline"]
    with lock:
        if incident_id not in p.incidents:
            raise HTTPException(404, "no such incident")
        lines = narrate.facts(p.incidents[incident_id])
    if not p.ai:
        raise HTTPException(409, "AI summaries are turned off on this server")
    if not writing.acquire(blocking=False):
        raise HTTPException(409, "another summary is being written, so try again in a minute")
    try:
        text = narrate.write(lines, p.lookup, p.ai)
    except narrate.Unusable as error:
        with lock:
            p.audit.write("ai_summary", incident_id=incident_id, analyst=d.analyst, model=p.ai.model, sent_to=p.ai.outside, result=str(error))
        raise HTTPException(502, str(error)) from error
    finally:
        writing.release()
    with lock:
        attempt(lambda: p.keep_summary(incident_id, lines, d.analyst, text))
        return p.view(p.incidents[incident_id])


def change(incident_id, index, apply):
    """`index` is None when the whole incident is meant."""
    with lock:
        p = state["pipeline"]
        if incident_id not in p.incidents or index is not None and not 0 <= index < len(p.incidents[incident_id]["actions"]):
            raise HTTPException(404, "no such action")
        attempt(lambda: apply(p))
        return p.view(p.incidents[incident_id])


def attempt(apply):
    try:
        return apply()
    except (ValueError, PermissionError) as error:
        raise HTTPException(409, str(error)) from error


@app.post("/api/v1/findings", dependencies=[needs("BLUE_INGEST_TOKEN")])
def add_finding(finding: dict):
    with lock:
        try:
            new = attempt(lambda: state["pipeline"].add_finding(finding))
        except ValidationError as error:
            raise HTTPException(422, f"{error.json_path}: {error.message[:300]}") from error
        return {"finding_id": finding["finding_id"], "new": new, "status": state["pipeline"].findings[finding["finding_id"]]["status"]}


@app.get("/api/v1/findings", dependencies=[needs("BLUE_ANALYST_TOKEN")])
def findings():
    with lock:
        return list(state["pipeline"].findings.values())


@app.post("/api/v1/findings/{finding_id}/{what}", dependencies=[needs("BLUE_ANALYST_TOKEN")])
def change_patch(finding_id: str, what: Literal["patch", "unpatch"], d: Release):
    with lock:
        p = state["pipeline"]
        if finding_id not in p.findings:
            raise HTTPException(404, "no such finding")
        attempt(lambda: (p.patch_finding if what == "patch" else p.unpatch_finding)(finding_id, d.analyst, d.reason))
        return p.findings[finding_id]


app.mount("/", Screen(directory=Path(__file__).parent / "static", html=True))      # last, so the API routes win
