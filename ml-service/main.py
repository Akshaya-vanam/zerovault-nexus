from fastapi import FastAPI
from pydantic import BaseModel, Field
from detector import Detector

app = FastAPI(title="ZeroVault ML Anomaly Service")
detector = Detector()


class AccessEvent(BaseModel):
    actor_id: str
    hour_of_day: float = Field(ge=0, le=23.99)
    requests_per_min: float = Field(ge=0)
    distinct_secrets_1h: float = Field(ge=0)
    denied_ratio: float = Field(ge=0, le=1)
    new_ip: bool


@app.get("/healthz")
def health():
    return {"status": "ok"}


@app.post("/score")
def score(e: AccessEvent):
    v = detector.score([e.hour_of_day, e.requests_per_min, e.distinct_secrets_1h, e.denied_ratio, float(e.new_ip)])
    return {"actor_id": e.actor_id, "anomalous": v.anomalous,
            "isolation_forest_score": v.if_score, "autoencoder_error": v.ae_error}
