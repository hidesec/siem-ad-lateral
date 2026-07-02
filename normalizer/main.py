from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="SIEM Normalizer", version="0.1.0")


class IngestRequest(BaseModel):
    log_line: str
    log_source: str

@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/ingest")
def ingest(req: IngestRequest):
    return {"status": "not_implemented", "log_source": req.log_source}
