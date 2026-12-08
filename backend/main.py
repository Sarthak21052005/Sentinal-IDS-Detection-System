
import sys
import threading

from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.database.database import Base, engine, get_db
from backend.database.models import SecurityEvent

from backend.api.schemas import (
    SecurityEventCreate,
    SecurityEventResponse,
    SecurityEventDetailResponse
)


# --------------------------------------------------
# Detection Engine Imports
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DETECTION_ENGINE_DIR = PROJECT_ROOT / "detection-engine"

sys.path.insert(0, str(DETECTION_ENGINE_DIR))

from packet_capture import PacketCapture
from detection_engine import DetectionEngine


# --------------------------------------------------
# Network Monitoring Configuration
# --------------------------------------------------

MONITORED_INTERFACES = ["enp0s8", "enp0s9"]

MAX_TRAFFIC_RECORDS = 2000


# --------------------------------------------------
# Live Traffic Storage
# --------------------------------------------------

class TrafficMonitor:
    """
    Thread-safe, bounded in-memory storage for captured packets.

    Normal traffic is not permanently stored in SQLite.
    """

    def __init__(self, max_records=MAX_TRAFFIC_RECORDS):

        self.packets = deque(maxlen=max_records)
        self.lock = threading.Lock()
        self.total_packets = 0

    def add_packet(self, packet_event):
        """Add a normalized packet to the traffic buffer."""

        with self.lock:

            self.total_packets += 1

            packet_record = dict(packet_event)

            packet_record["traffic_id"] = self.total_packets

            self.packets.append(packet_record)

    def get_packets(self, limit=100):
        """Return the latest captured packets."""

        with self.lock:

            packets = list(self.packets)

            return list(reversed(packets[-limit:]))

    def get_stats(self):
        """Return traffic monitoring statistics."""

        with self.lock:

            return {
                "total_packets_captured": self.total_packets,
                "buffered_packets": len(self.packets),
                "buffer_capacity": self.packets.maxlen
            }


# --------------------------------------------------
# FastAPI Lifespan
# --------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Manage database initialization and packet capture lifecycle.
    """

    # Create database tables if they do not exist.
    Base.metadata.create_all(bind=engine)

    # One shared detection engine for both interfaces.
    detection_engine = DetectionEngine()

    # Shared traffic monitor for all capture interfaces.
    traffic_monitor = TrafficMonitor()

    app.state.traffic_monitor = traffic_monitor

    captures = [
        PacketCapture(
            interface=interface,
            detection_engine=detection_engine,
            traffic_monitor=traffic_monitor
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

        print(
            f"Monitoring interfaces: {MONITORED_INTERFACES}"
        )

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


# --------------------------------------------------
# FastAPI Application
# --------------------------------------------------

app = FastAPI(
    title="SENTINAL IDS",
    description="Intrusion Detection and Defense System - Phase 1",
    version="0.2.0",
    lifespan=lifespan
)


# --------------------------------------------------
# Root Endpoint
# --------------------------------------------------

@app.get("/")
async def root():

    return {
        "system": "SENTINAL",
        "message": "Intrusion Detection System is running",
        "phase": "Phase 1"
    }


# --------------------------------------------------
# Health Endpoint
# --------------------------------------------------

@app.get("/api/health")
async def health_check():

    captures = getattr(
        app.state,
        "packet_captures",
        []
    )

    capture_status = {
        capture.interface: (
            capture.sniffer is not None
            and capture.sniffer.running
        )
        for capture in captures
    }

    return {
        "status": "healthy",
        "system": "SENTINAL",
        "backend": "FastAPI",
        "packet_capture": capture_status
    }


# --------------------------------------------------
# Create Security Event
# --------------------------------------------------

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


# --------------------------------------------------
# Get All Security Events
# --------------------------------------------------

@app.get(
    "/api/events",
    response_model=list[SecurityEventResponse]
)
def get_events(
    db: Session = Depends(get_db)
):

    return (
        db.query(SecurityEvent)
        .order_by(SecurityEvent.id.desc())
        .all()
    )


# --------------------------------------------------
# Get Individual Incident Details
# --------------------------------------------------

@app.get(
    "/api/events/{event_id}",
    response_model=SecurityEventDetailResponse
)
def get_event_details(
    event_id: int,
    db: Session = Depends(get_db)
):

    event = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.id == event_id)
        .first()
    )

    if event is None:

        raise HTTPException(
            status_code=404,
            detail="Security event not found."
        )

    return event


# --------------------------------------------------
# Get Live Network Traffic
# --------------------------------------------------

@app.get("/api/traffic")
def get_live_traffic(
    limit: int = Query(default=100, ge=1, le=1000)
):

    traffic_monitor = getattr(
        app.state,
        "traffic_monitor",
        None
    )

    if traffic_monitor is None:

        return {
            "total": 0,
            "packets": []
        }

    packets = traffic_monitor.get_packets(limit)

    return {
        "total": len(packets),
        "packets": packets
    }


# --------------------------------------------------
# Get Network Traffic Statistics
# --------------------------------------------------

@app.get("/api/traffic/stats")
def get_traffic_stats():

    traffic_monitor = getattr(
        app.state,
        "traffic_monitor",
        None
    )

    if traffic_monitor is None:

        return {
            "total_packets_captured": 0,
            "buffered_packets": 0,
            "buffer_capacity": MAX_TRAFFIC_RECORDS
        }

    return traffic_monitor.get_stats()
