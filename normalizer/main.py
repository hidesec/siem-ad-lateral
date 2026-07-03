import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from opensearch_client import index_event, index_unmatched
from parser import parse_samba_log_line
from tailer import SambaLogTailer

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

SAMBA_LOG_DIR = "/var/log/samba"
_tailer: SambaLogTailer | None = None


def _on_new_line(line: str, filename: str):
    event = parse_samba_log_line(line, log_source=filename)
    if event is None:
        return
    try:
        index_event(event)
        log.info("indexed %s for user=%s src=%s", event["event_type"], event["user"], event["src_ip"])
    except Exception as exc:
        log.error("opensearch error: %s", exc)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _tailer
    _tailer = SambaLogTailer(SAMBA_LOG_DIR, callback=_on_new_line)
    _tailer.start()
    log.info("tailer started on %s", SAMBA_LOG_DIR)
    yield
    if _tailer:
        _tailer.stop()


app = FastAPI(title="SIEM Normalizer", version="0.2.0", lifespan=lifespan)


class IngestRequest(BaseModel):
    log_line: str
    log_source: str


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/ingest", status_code=200)
def ingest(req: IngestRequest):
    event = parse_samba_log_line(req.log_line, log_source=req.log_source)
    if event is None:
        try:
            index_unmatched(req.log_line, req.log_source)
        except Exception as exc:
            log.error("opensearch error: %s", exc)
        raise HTTPException(status_code=422, detail="unmatched")
    try:
        index_event(event)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))
    return {"status": "processed", "event_type": event["event_type"]}
