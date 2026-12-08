
import sys
import asyncio
import threading

from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import (
    FastAPI,
    Depends,
    HTTPException,
    Query,
    WebSocket,
    WebSocketDisconnect
)
from fastapi.encoders import jsonable_encoder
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

# Maximum pending packets per WebSocket client.
WEBSOCKET_QUEUE_SIZE = 500


# --------------------------------------------------
# WebSocket Connection Manager
# --------------------------------------------------

class TrafficWebSocketManager:
    """
    Manages multiple WebSocket clients.

    Scapy capture threads publish packets through the
    main FastAPI event loop.

    Each client has an independent bounded queue so
    slow clients cannot block packet capture.
    """

    def __init__(self, queue_size=WEBSOCKET_QUEUE_SIZE):

        self.connections = {}

        self.queue_size = queue_size

        self.event_loop = None

    def set_event_loop(self, event_loop):
        """Store the FastAPI application's running event loop."""

        self.event_loop = event_loop

    async def connect(self, websocket: WebSocket):
        """Accept a client and create its packet queue."""

        await websocket.accept()

        packet_queue = asyncio.Queue(
            maxsize=self.queue_size
        )

        sender_task = asyncio.create_task(
            self._sender(websocket, packet_queue)
        )

        self.connections[websocket] = {
            "queue": packet_queue,
            "sender_task": sender_task
        }

    async def disconnect(self, websocket: WebSocket):
        """Remove a disconnected client and stop its sender."""

        connection = self.connections.pop(
            websocket,
            None
        )

        if connection is None:
            return

        sender_task = connection["sender_task"]

        sender_task.cancel()

        await asyncio.gather(
            sender_task,
            return_exceptions=True
        )

    def publish_from_thread(self, packet):
        """
        Schedule a packet broadcast from a Scapy thread.

        This method does not wait for WebSocket clients.
        """

        if self.event_loop is None:
            return

        try:

            self.event_loop.call_soon_threadsafe(
                self._publish_on_loop,
                packet
            )

        except RuntimeError:
            # Event loop may already be shutting down.
            pass

    def _publish_on_loop(self, packet):
        """
        Distribute a packet to all connected clients.

        This method executes on the FastAPI event loop.
        """

        packet_data = jsonable_encoder(packet)

        for connection in list(self.connections.values()):

            packet_queue = connection["queue"]

            # Discard the oldest pending packet if the
            # client queue is full.
            if packet_queue.full():

                try:
                    packet_queue.get_nowait()

                except asyncio.QueueEmpty:
                    pass

            try:

                packet_queue.put_nowait(packet_data)

            except asyncio.QueueFull:
                pass

    async def _sender(self, websocket, packet_queue):
        """Send queued packets to one WebSocket client."""

        try:

            while True:

                packet = await packet_queue.get()

                await websocket.send_json({
                    "type": "packet",
                    "data": packet
                })

        except (WebSocketDisconnect, RuntimeError):
            pass

        except asyncio.CancelledError:
            raise

        except Exception as error:

            print(
                f"WebSocket sender error: {error}"
            )

    def get_connection_count(self):
        """Return the number of active WebSocket clients."""

        return len(self.connections)


# --------------------------------------------------
# Live Traffic Storage
# --------------------------------------------------

class TrafficMonitor:
    """
    Thread-safe, bounded in-memory storage for captured packets.

    Normal traffic is not permanently stored in SQLite.

    Every new packet is also published to connected
    WebSocket clients.
    """

    def __init__(
        self,
        max_records=MAX_TRAFFIC_RECORDS,
        broadcaster=None
    ):

        self.packets = deque(maxlen=max_records)

        self.lock = threading.Lock()

        self.total_packets = 0

        self.broadcaster = broadcaster

    def add_packet(self, packet_event):
        """Store and broadcast a normalized packet."""

        with self.lock:

            self.total_packets += 1

            packet_record = dict(packet_event)

            packet_record["traffic_id"] = self.total_packets

            self.packets.append(packet_record)

        # Broadcast outside the storage lock.
        # This avoids holding the lock while scheduling updates.
        if self.broadcaster is not None:

            self.broadcaster.publish_from_thread(
                packet_record
            )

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
    Manage database initialization, WebSocket broadcasting
    and packet capture lifecycle.
    """

    # Create database tables if they do not exist.
    Base.metadata.create_all(bind=engine)

    # One shared detection engine for both interfaces.
    detection_engine = DetectionEngine()

    # Create the WebSocket manager and attach the
    # currently running FastAPI event loop.
    traffic_broadcaster = TrafficWebSocketManager()

    traffic_broadcaster.set_event_loop(
        asyncio.get_running_loop()
    )

    app.state.traffic_broadcaster = traffic_broadcaster

    # Shared traffic monitor for all capture interfaces.
    traffic_monitor = TrafficMonitor(
        broadcaster=traffic_broadcaster
    )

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

        # Stop packet capture first.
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
    version="0.3.0",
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

    broadcaster = getattr(
        app.state,
        "traffic_broadcaster",
        None
    )

    return {
        "status": "healthy",
        "system": "SENTINAL",
        "backend": "FastAPI",
        "packet_capture": capture_status,
        "websocket": {
            "active_connections": (
                broadcaster.get_connection_count()
                if broadcaster else 0
            )
        }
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
# Get Live Network Traffic (REST)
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


# --------------------------------------------------
# WebSocket: Live Network Traffic
# --------------------------------------------------

@app.websocket("/ws/traffic")
async def websocket_traffic(websocket: WebSocket):
    """
    Real-time packet stream.

    Every new captured packet is sent in this format:

    {
        "type": "packet",
        "data": {
            "traffic_id": 1,
            "protocol": "TCP",
            ...
        }
    }
    """

    broadcaster = getattr(
        app.state,
        "traffic_broadcaster",
        None
    )

    if broadcaster is None:

        await websocket.close(
            code=1013,
            reason="Traffic monitor is not initialized"
        )

        return

    await broadcaster.connect(websocket)

    try:

        # Keep the connection alive and detect client
        # disconnections. Packet sending happens in the
        # manager's independent sender task.
        while True:

            await websocket.receive_text()

    except WebSocketDisconnect:
        pass

    finally:

        await broadcaster.disconnect(websocket)
