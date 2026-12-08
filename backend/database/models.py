
from sqlalchemy import Column, Integer, String, DateTime, Text
from sqlalchemy.sql import func

from backend.database.database import Base


class SecurityEvent(Base):
    __tablename__ = "security_events"

    # Primary identifier
    id = Column(Integer, primary_key=True, index=True)

    # Event timestamp
    timestamp = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )

    # Event classification
    event_type = Column(String(100), nullable=False, index=True)

    # Network addressing
    source_ip = Column(String(45), nullable=True)
    destination_ip = Column(String(45), nullable=True)

    source_mac = Column(String(17), nullable=True)
    destination_mac = Column(String(17), nullable=True)

    # Network protocol information
    protocol = Column(String(20), nullable=True)

    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)

    # Packet information
    packet_size = Column(Integer, nullable=True)
    interface = Column(String(30), nullable=True)

    # ARP information
    arp_operation = Column(Integer, nullable=True)
    previous_mac = Column(String(17), nullable=True)
    observed_mac = Column(String(17), nullable=True)

    # Complete normalized packet metadata
    packet_details = Column(Text, nullable=True)

    # Threat assessment
    threat_score = Column(Integer, default=0, nullable=False)

    severity = Column(
        String(20),
        default="INFO",
        nullable=False,
        index=True
    )

    detection_method = Column(String(100), nullable=True)

    description = Column(Text, nullable=False)

    # Response information
    response_action = Column(String(100), default="NONE")

    response_status = Column(
        String(100),
        default="NOT_APPLICABLE"
    )
