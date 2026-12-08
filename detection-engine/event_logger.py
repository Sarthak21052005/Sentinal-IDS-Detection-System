
from datetime import datetime

from backend.database.database import SessionLocal
from backend.database.models import SecurityEvent


def save_security_event(event_data):
    """
    Save a detected security event to the SENTINAL SQLite database.

    Args:
        event_data (dict): Security event information generated
                           by the DetectionEngine.

    Returns:
        int: ID of the newly created database event.
    """

    db = SessionLocal()

    try:

        # Convert the original packet timestamp into a datetime.
        timestamp_value = event_data.get("timestamp")

        if isinstance(timestamp_value, str):
            timestamp_value = datetime.fromisoformat(
                timestamp_value.replace("Z", "+00:00")
            )

        security_event = SecurityEvent(

            # Event identification
            event_type=event_data["event_type"],

            # Timestamp
            timestamp=timestamp_value,

            # Network addressing
            source_ip=event_data.get("source_ip"),
            destination_ip=event_data.get("destination_ip"),

            source_mac=event_data.get("source_mac"),
            destination_mac=event_data.get("destination_mac"),

            # Protocol information
            protocol=event_data.get("protocol"),

            source_port=event_data.get("source_port"),
            destination_port=event_data.get("destination_port"),

            # Packet information
            packet_size=event_data.get("packet_size"),
            interface=event_data.get("interface"),

            # ARP information
            arp_operation=event_data.get("arp_operation"),
            previous_mac=event_data.get("previous_mac"),
            observed_mac=event_data.get("observed_mac"),

            # Complete packet metadata
            packet_details=event_data.get("packet_details"),

            # Threat assessment
            threat_score=event_data.get("threat_score", 0),
            severity=event_data.get("severity", "INFO"),

            detection_method=event_data.get("detection_method"),
            description=event_data["description"],

            # Response information
            response_action=event_data.get("response_action", "NONE"),
            response_status=event_data.get(
                "response_status",
                "NOT_APPLICABLE"
            )
        )

        db.add(security_event)

        db.commit()

        db.refresh(security_event)

        return security_event.id

    except Exception:

        db.rollback()
        raise

    finally:

        db.close()
