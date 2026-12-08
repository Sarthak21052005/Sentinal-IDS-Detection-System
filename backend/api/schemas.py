
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict


class SecurityEventBase(BaseModel):
    event_type: str

    # Network addressing
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None

    source_mac: Optional[str] = None
    destination_mac: Optional[str] = None

    # Protocol information
    protocol: Optional[str] = None

    source_port: Optional[int] = None
    destination_port: Optional[int] = None

    # Packet information
    packet_size: Optional[int] = None
    interface: Optional[str] = None

    # ARP information
    arp_operation: Optional[int] = None
    previous_mac: Optional[str] = None
    observed_mac: Optional[str] = None

    # Additional packet metadata
    packet_details: Optional[str] = None

    # Threat assessment
    threat_score: int = 0
    severity: str = "INFO"

    detection_method: Optional[str] = None
    description: str

    # Response information
    response_action: str = "NONE"
    response_status: str = "NOT_APPLICABLE"


class SecurityEventCreate(SecurityEventBase):
    pass


class SecurityEventResponse(SecurityEventBase):
    id: int
    timestamp: datetime

    model_config = ConfigDict(from_attributes=True)


class SecurityEventDetailResponse(SecurityEventResponse):
    """
    Detailed representation of an individual security incident.
    """

    pass
