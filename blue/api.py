"""Local HTTP API. Run: uvicorn blue.api:app --host 127.0.0.1 --port 8411"""
import hmac
import os
from contextlib import asynccontextmanager
from threading import Lock
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from .pipeline import Pipeline, load_assets, train

lock, state = Lock(), {}


@asynccontextmanager
async def start(app):
    if not (os.getenv("BLUE_ANALYST_TOKEN") and os.getenv("BLUE_INGEST_TOKEN")):
        raise RuntimeError("Set BLUE_ANALYST_TOKEN and BLUE_INGEST_TOKEN")
    state["pipeline"] = Pipeline(train(), load_assets())
    yield


app = FastAPI(title="Blue SOC (CNC 411)", lifespan=start)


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
    analyst: str = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=3, max_length=1000)


@app.get("/health")
def health():
    return {"status": "ok", "audit_intact": state["pipeline"].audit.verify()}


@app.post("/api/v1/events", dependencies=[needs("BLUE_INGEST_TOKEN")])
def events(batch: Batch):
    with lock:
        return state["pipeline"].ingest([(x.source, x.raw) for x in batch.logs], batch.batch_id)


@app.get("/api/v1/incidents", dependencies=[needs("BLUE_ANALYST_TOKEN")])
def incidents():
    with lock:
        p = state["pipeline"]
        return [p.view(i) for i in p.incidents.values()]


@app.post("/api/v1/incidents/{incident_id}/actions/{index}/decision", dependencies=[needs("BLUE_ANALYST_TOKEN")])
def decide(incident_id: str, index: int, d: Decision):
    with lock:
        p = state["pipeline"]
        if incident_id not in p.incidents or not 0 <= index < len(p.incidents[incident_id]["actions"]):
            raise HTTPException(404, "no such action")
        try:
            p.decide(incident_id, index, d.approve, d.analyst, d.reason)
        except (ValueError, PermissionError) as error:
            raise HTTPException(409, str(error)) from error
        return p.view(p.incidents[incident_id])
