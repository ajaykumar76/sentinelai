from collections import Counter

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.collectors.windows_event_collector import collect_security_events
from app.detectors.process_detector import detect_process_creation


app = FastAPI(
    title="SentinelAI",
    description="SOC investigation and deterministic threat detection platform",
    version="0.2.0",
)


class DetectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    hours: int = Field(default=1, ge=1, le=168)
    max_events: int = Field(default=100, ge=1, le=1000)


@app.get("/")
def home():
    return {
        "application": "SentinelAI",
        "status": "running",
        "version": "0.2.0",
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "SentinelAI API",
    }


@app.post("/api/v1/detect")
def detect(request: DetectionRequest):
    try:
        events = collect_security_events(
            hours=request.hours,
            max_events=request.max_events,
        )
    except RuntimeError as exc:
        raise HTTPException(
            status_code=503,
            detail="Windows Security event collection failed.",
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=502,
            detail="The event collector returned invalid data.",
        ) from exc

    alerts = detect_process_creation(events)

    event_counts = Counter(
        str(event.get("event_id"))
        for event in events
    )

    process_events_analyzed = sum(
        1 for event in events
        if event.get("event_id") == 4688
    )

    return {
        "status": "completed",
        "collection_window_hours": request.hours,
        "max_events_per_event_id": request.max_events,
        "events_collected": len(events),
        "process_events_analyzed": process_events_analyzed,
        "event_counts": dict(event_counts),
        "alerts_generated": len(alerts),
        "alerts": alerts,
        "automated_response": False,
    }
