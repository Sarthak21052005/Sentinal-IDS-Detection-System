
import json
import threading
import time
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
    """
    Central detection engine for SENTINAL.

    Maintains interface-specific ARP mappings and
    generates security events for conflicting ARP replies.
    """

    def __init__(self, conflict_alert_cooldown=60):

        # Key format: (interface, IP address)
        self.arp_table = {}

        # Key format:
        # (interface, IP, previous MAC, observed MAC)
        # Value: last alert time (monotonic clock)
        self.reported_conflicts = {}

        self.conflict_alert_cooldown = conflict_alert_cooldown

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
            "timestamp": packet_event.get("timestamp"),

            "event_type": event_type,

            "source_ip": packet_event.get("src_ip"),
            "destination_ip": packet_event.get("dst_ip"),

            "source_mac": packet_event.get("src_mac"),
            "destination_mac": packet_event.get("dst_mac"),

            "protocol": packet_event.get("protocol"),

            "source_port": packet_event.get("src_port"),
            "destination_port": packet_event.get("dst_port"),

            "packet_size": packet_event.get("packet_size"),
            "interface": packet_event.get("interface"),

            "arp_operation": packet_event.get("arp_op"),

            "previous_mac": previous_mac,
            "observed_mac": observed_mac,

            "packet_details": packet_details,

            "threat_score": score,
            "severity": severity,

            "detection_method": detection_method,
            "description": description,

            "response_action": "NONE",
            "response_status": "NOT_APPLICABLE",
        }

    # --------------------------------------------------
    # ARP Spoofing Detection
    # --------------------------------------------------

    def detect_arp_spoofing(self, packet_event):
        """
        Detect conflicting IP-to-MAC mappings from ARP replies.

        Mappings are maintained separately for each interface.

        The first observed mapping becomes a learned baseline.
        Conflicting advertisements generate security events.

        IMPORTANT:
        A conflicting MAC does not automatically replace the
        learned baseline. This prevents an observed conflict
        from silently becoming the new trusted mapping.
        """

        if packet_event.get("protocol") != "ARP":
            return None

        # Process ARP replies only.
        if packet_event.get("arp_op") != 2:
            return None

        source_ip = packet_event.get("src_ip")
        source_mac = packet_event.get("src_mac")
        interface = packet_event.get("interface") or "UNKNOWN"

        if not source_ip or not source_mac:
            return None

        normalized_mac = source_mac.strip().lower()

        if not normalized_mac:
            return None

        # Interface-specific mapping key.
        mapping_key = (interface, source_ip)

        current_time = time.monotonic()

        with self.lock:

            previous_mac = self.arp_table.get(mapping_key)

            # First observation: learn the baseline.
            if previous_mac is None:

                self.arp_table[mapping_key] = normalized_mac

                return None

            # Same MAC: legitimate matching observation.
            if previous_mac == normalized_mac:
                return None

            conflict_key = (
                interface,
                source_ip,
                previous_mac,
                normalized_mac
            )

            last_alert_time = self.reported_conflicts.get(
                conflict_key
            )

            # Suppress repeated alerts during the cooldown.
            if (
                last_alert_time is not None
                and current_time - last_alert_time
                < self.conflict_alert_cooldown
            ):
                return None

            # Record the alert time.
            self.reported_conflicts[conflict_key] = current_time

            # Do NOT overwrite the original baseline here.

        description = (
            f"Conflicting MAC advertisement detected for IP "
            f"{source_ip} on interface {interface}. "
            f"Previously observed MAC: {previous_mac}; "
            f"newly observed MAC: {normalized_mac}."
        )

        return self.create_security_event(
            packet_event=packet_event,
            event_type="ARP_SPOOFING_SUSPECTED",
            detection_method="ARP_MAPPING_CONFLICT",
            description=description,
            previous_mac=previous_mac,
            observed_mac=normalized_mac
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
