"""Local API for the TraceGuard AI learning lab."""

import sqlite3

from fastapi import Depends, FastAPI, HTTPException, Path, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from . import attack, ingestion, investigation, ollama, reports, store, wazuh
from .models import Alert, StoredEvent, Summary

app = FastAPI(title="TraceGuard AI API", version="0.1.0")


@app.middleware("http")
async def local_only(request: Request, call_next):
    """Reject nonlocal peers and cross-origin browser writes."""
    peer = request.client.host if request.client else None
    host = request.url.hostname
    local = {"127.0.0.1", "::1", "localhost"}
    testing = peer == "testclient" and host == "testserver"
    if not testing and (peer not in local or host not in local):
        return JSONResponse(status_code=403, content={"detail": "Local access only"})
    origin = request.headers.get("origin")
    if request.method == "POST" and origin and origin != str(request.base_url).rstrip("/"):
        return JSONResponse(status_code=403, content={"detail": "Cross-origin write denied"})
    return await call_next(request)


class Info(BaseModel):
    name: str
    version: str


class Health(BaseModel):
    status: str
    service: str
    version: str


@app.get("/")
def root() -> Info:
    """Identify the running application."""
    return Info(name=app.title, version=app.version)


@app.get("/health")
def health() -> Health:
    """Confirm that the API can respond to a request."""
    return Health(status="ok", service="traceguard-ai-api", version=app.version)


@app.exception_handler(sqlite3.Error)
@app.exception_handler(OSError)
async def storage_error(request: Request, exc: Exception):
    return JSONResponse(status_code=503, content={"detail": "Local storage unavailable"})


async def require_empty_request(request: Request):
    if request.query_params:
        raise HTTPException(422, "This operation accepts no parameters")
    async for chunk in request.stream():
        if chunk:
            raise HTTPException(422, "This operation accepts no body")


@app.exception_handler(ingestion.InvalidSample)
async def invalid_sample(request: Request, exc: ingestion.InvalidSample):
    return JSONResponse(status_code=422, content={
        "detail": {"line": exc.line, "reason": str(exc)}
    })


@app.post("/api/v1/events/ingest-sample", dependencies=[Depends(require_empty_request)])
def ingest() -> Summary:
    return ingestion.ingest_sample()


@app.post("/api/v1/context/ingest-sample", dependencies=[Depends(require_empty_request)])
def import_context():
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        store.context.sample(db)
        return {"inserted": db.total_changes, "duplicates": 1 - db.total_changes}


@app.post("/api/v1/wazuh/ingest-sample", dependencies=[Depends(require_empty_request)])
def import_wazuh() -> wazuh.ImportSummary:
    return wazuh.ingest_sample()


@app.get("/api/v1/wazuh/alerts")
def imported_alerts() -> list[wazuh.ImportedAlert]:
    return store.wazuh_alerts()


@app.post("/api/v1/wazuh/ingest-mitre-sample", dependencies=[Depends(require_empty_request)])
def import_tagged_sample() -> wazuh.ImportSummary:
    return wazuh.ingest_sample(tagged=True)


@app.get("/api/v1/mitre/techniques")
def techniques() -> attack.Catalog:
    return attack.CATALOG


@app.get("/api/v1/mitre/techniques/{technique_id}")
def technique(technique_id: str = Path(pattern=attack.ID_PATTERN)) -> attack.Technique:
    item = attack.BY_ID.get(technique_id)
    if item is None:
        raise HTTPException(404, "Technique outside local catalog")
    return item


@app.get("/api/v1/events")
def list_events() -> list[StoredEvent]:
    return store.events()


@app.exception_handler(ollama.AIError)
async def ai_error(request: Request, exc: ollama.AIError):
    return JSONResponse(status_code=exc.code, content={"detail": str(exc)})


@app.get("/api/v1/ai/health")
def ai_health() -> dict[str, str]:
    client = ollama.Ollama()
    client.check()
    return {"status": "ready", "model": client.model}


@app.post("/api/v1/alerts/{alert_id}/investigate", dependencies=[Depends(require_empty_request)])
def investigate_alert(
    alert_id: str = Path(pattern="^[0-9a-f]{64}$"),
) -> investigation.Investigation:
    return investigation.investigate(alert_id, ollama.Ollama())


@app.get("/api/v1/alerts/{alert_id}/investigations")
def investigation_history(alert_id: str = Path(pattern="^[0-9a-f]{64}$")):
    return investigation.history(alert_id)


@app.post("/api/v1/investigations/{review_id}/review")
def review_investigation(decision: investigation.Review, review_id: int = Path(gt=0, le=2**63-1)):
    return investigation.review(review_id, decision)


@app.get("/api/v1/alerts")
def list_alerts() -> list[Alert]:
    return store.alerts()


@app.post("/api/v1/reports/traceguard/{alert_id}", dependencies=[Depends(require_empty_request)])
def native_report(alert_id: str = Path(pattern="^[0-9a-f]{64}$")):
    return reports.export(alert_id)


@app.post("/api/v1/reports/traceguard/{alert_id}/{review_id}",
          dependencies=[Depends(require_empty_request)])
def reviewed_report(alert_id: str = Path(pattern="^[0-9a-f]{64}$"),
                    review_id: int = Path(gt=0, le=2**63-1)):
    return reports.export(alert_id, review_id=review_id)


@app.post("/api/v1/reports/wazuh/{manager}/{alert_id}", dependencies=[Depends(require_empty_request)])
def offline_report(manager: str = Path(pattern="^lab-[a-z0-9-]{1,32}$"),
                   alert_id: str = Path(pattern=r"^[0-9]{1,20}\.[0-9]{1,20}$")):
    return reports.export(alert_id, manager=manager)


@app.get("/api/v1/alerts/{alert_id}")
def alert_detail(alert_id: str = Path(pattern="^[0-9a-f]{64}$")) -> Alert:
    matches = store.alerts(alert_id)
    if not matches:
        raise HTTPException(404, "Alert not found")
    return matches[0]
