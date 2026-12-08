
import json
import threading
from pathlib import Path
import importlib.util


# --------------------------------------------------
# Load Event Logger
# --------------------------------------------------

ENGINE_DIR = Path(__file__).resolve().parent
EVENT_LOGGER_PATH = ENGINE_DIR / "event_logger.py"

spec = importlib.util.spec_from_file_location(
    "sentinal_event_logger",
    EVENT_LOGGER_PATH
)

event_logger = importlib.util.module_from_spec(spec)
spec.loader.exec_module(event_logger)

save_security_event = event_logger.save_security_event


# --------------------------------------------------
# Threat Scoring
# --------------------------------------------------

class ThreatScoring:
    """
    Centralized threat scoring and severity classification.
    """

    @staticmethod
    def calculate_score(event_type):

        scores = {
            "ARP_SPOOFING_SUSPECTED": 85,
            "DNS_ANOMALY_SUSPECTED": 70,
            "SIGNATURE_MATCH": 75,
            "SUSPICIOUS_ACTIVITY": 50,
        }

        return scores.get(event_type, 10)

    @staticmethod
    def get_severity(score):

        if score >= 90:
            return "CRITICAL"

        elif score >= 70:
            return "HIGH"

        elif score >= 40:
            return "MEDIUM"

        elif score >= 20:
            return "LOW"

        else:
            return "INFO"


# --------------------------------------------------
# Detection Engine
# --------------------------------------------------

class DetectionEngine:

    def __init__(self):

        self.arp_table = {}
        self.reported_conflicts = set()

        self.lock = threading.Lock()

    # --------------------------------------------------
    # Security Event Creation
    # --------------------------------------------------

    def create_security_event(
        self,
        packet_event,
        event_type,
        detection_method,
        description,
        previous_mac=None,
        observed_mac=None
    ):
        """
        Construct a security event using normalized
        packet metadata.
        """

        score = ThreatScoring.calculate_score(event_type)

        severity = ThreatScoring.get_severity(score)

        packet_details = json.dumps(
            packet_event,
            default=str
        )

        return {

            # Original packet timestamp
            "timestamp": packet_event.get("timestamp"),

            # Event identification
            "event_type": event_type,

            # Network addressing
            "source_ip": packet_event.get("src_ip"),
            "destination_ip": packet_event.get("dst_ip"),

            "source_mac": packet_event.get("src_mac"),
            "destination_mac": packet_event.get("dst_mac"),

            # Protocol information
            "protocol": packet_event.get("protocol"),

            "source_port": packet_event.get("src_port"),
            "destination_port": packet_event.get("dst_port"),

            # Packet information
            "packet_size": packet_event.get("packet_size"),
            "interface": packet_event.get("interface"),

            # ARP information
            "arp_operation": packet_event.get("arp_op"),

            "previous_mac": previous_mac,
            "observed_mac": observed_mac,

            # Complete packet metadata
            "packet_details": packet_details,

            # Threat assessment
            "threat_score": score,
            "severity": severity,

            "detection_method": detection_method,
            "description": description,

            # Response information
            "response_action": "NONE",
            "response_status": "NOT_APPLICABLE",
        }

    # --------------------------------------------------
    # ARP Spoofing Detection
    # --------------------------------------------------

    def detect_arp_spoofing(self, packet_event):
        """
        Detect conflicting IP-to-MAC mappings from ARP replies.

        The first observed mapping is treated as the baseline.
        A different MAC advertising the same IP generates
        a security event.
        """

        if packet_event.get("protocol") != "ARP":
            return None

        # Only process ARP replies.
        if packet_event.get("arp_op") != 2:
            return None

        source_ip = packet_event.get("src_ip")
        source_mac = packet_event.get("src_mac")

        if not source_ip or not source_mac:
            return None

        with self.lock:

            previous_mac = self.arp_table.get(source_ip)

            # First observation: learn the mapping.
            if previous_mac is None:

                self.arp_table[source_ip] = source_mac

                return None

            # No conflict: refresh the mapping.
            if previous_mac.lower() == source_mac.lower():

                return None

            conflict_key = (
                source_ip,
                previous_mac.lower(),
                source_mac.lower()
            )

            # Avoid repeatedly reporting the same conflict.
            if conflict_key in self.reported_conflicts:

                return None

            self.reported_conflicts.add(conflict_key)

            self.arp_table[source_ip] = source_mac

        description = (
            f"Conflicting MAC advertisement detected for IP "
            f"{source_ip}. Previously observed MAC: "
            f"{previous_mac}; newly observed MAC: {source_mac}."
        )

        return self.create_security_event(
            packet_event=packet_event,
            event_type="ARP_SPOOFING_SUSPECTED",
            detection_method="ARP_MAPPING_CONFLICT",
            description=description,
            previous_mac=previous_mac,
            observed_mac=source_mac
        )

    # --------------------------------------------------
    # Run Detection Rules
    # --------------------------------------------------

    def detect_packet(self, packet_event):
        """
        Run available detection rules against a normalized packet.

        Returns a list because one packet may eventually
        trigger multiple detection rules.
        """

        detected_events = []

        arp_event = self.detect_arp_spoofing(packet_event)

        if arp_event:

            detected_events.append(arp_event)

        return detected_events

    # --------------------------------------------------
    # Process and Save Security Events
    # --------------------------------------------------

    def process_packet(self, packet_event):
        """
        Process a normalized packet and persist detected
        security events in the SQLite database.
        """

        detected_events = self.detect_packet(packet_event)

        saved_events = []

        for event in detected_events:

            try:

                database_id = save_security_event(event)

                event["database_id"] = database_id

                saved_events.append(event)

                print(
                    f"[THREAT DETECTED] "
                    f"{event['event_type']} | "
                    f"Score: {event['threat_score']} | "
                    f"Severity: {event['severity']} | "
                    f"Database ID: {database_id}",
                    flush=True
                )

            except Exception as error:

                print(
                    f"[EVENT LOGGER ERROR] "
                    f"Could not save event: {error}",
                    flush=True
                )

        return saved_events


# --------------------------------------------------
# Standalone Compatibility
# --------------------------------------------------

_default_engine = DetectionEngine()


def detect_packet(packet_event):
    """
    Compatibility function for standalone detection usage.
    """

    return _default_engine.process_packet(packet_event)
