
import sys
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy.orm import Session

from backend.database.database import Base, engine, get_db
from backend.database.models import SecurityEvent
from backend.api.schemas import (
    SecurityEventCreate,
    SecurityEventResponse
)

# Make the detection-engine directory importable.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
DETECTION_ENGINE_DIR = PROJECT_ROOT / "detection-engine"

sys.path.insert(0, str(DETECTION_ENGINE_DIR))

from packet_capture import PacketCapture
from detection_engine import DetectionEngine


# Interfaces monitored by SENTINAL.
MONITORED_INTERFACES = ["enp0s8", "enp0s9"]

capture_instances = []


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage database and packet capture lifecycle."""

    Base.metadata.create_all(bind=engine)

    detection_engine = DetectionEngine()

    captures = [
        PacketCapture(
            interface=interface,
            detection_engine=detection_engine
        )
        for interface in MONITORED_INTERFACES
    ]

    app.state.packet_captures = captures

    started_captures = []

    try:
        for capture in captures:
            capture.start_background()
            started_captures.append(capture)

        print("SENTINAL packet capture started.")
        print(f"Monitoring interfaces: {MONITORED_INTERFACES}")

        yield

    finally:
        for capture in reversed(started_captures):
            try:
                capture.stop_background()
            except Exception as error:
                print(
                    f"Error stopping capture on "
                    f"{capture.interface}: {error}"
                )

        print("SENTINAL packet capture stopped.")


app = FastAPI(
    title="SENTINAL IDS",
    description="Intrusion Detection and Defense System - Phase 1",
    version="0.1.0",
    lifespan=lifespan
)


@app.get("/")
async def root():
    return {
        "system": "SENTINAL",
        "message": "Intrusion Detection System is running",
        "phase": "Phase 1"
    }


@app.get("/api/health")
async def health_check():
    return {
        "status": "healthy",
        "system": "SENTINAL",
        "backend": "FastAPI"
    }


@app.post(
    "/api/events",
    response_model=SecurityEventResponse,
    status_code=201
)
def create_event(
    event: SecurityEventCreate,
    db: Session = Depends(get_db)
):
    try:
        new_event = SecurityEvent(**event.model_dump())

        db.add(new_event)
        db.commit()
        db.refresh(new_event)

        return new_event

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Could not save security event."
        )


@app.get("/api/events", response_model=list[SecurityEventResponse])
def get_events(db: Session = Depends(get_db)):
    return (
        db.query(SecurityEvent)
        .order_by(SecurityEvent.id.desc())
        .all()
    )
