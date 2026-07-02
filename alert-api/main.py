from fastapi import FastAPI

app = FastAPI(
    title="SIEM Alert API",
    version="0.1.0",
    description="API untuk mengakses alert deteksi lateral movement.",
)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/alerts")
def list_alerts():
    return {"total": 0, "page": 1, "page_size": 20, "results": []}


@app.get("/alerts/{alert_id}")
def get_alert(alert_id: str):
    return {"detail": "not_implemented"}


@app.patch("/alerts/{alert_id}")
def update_alert_status(alert_id: str):
    return {"detail": "not_implemented"}
