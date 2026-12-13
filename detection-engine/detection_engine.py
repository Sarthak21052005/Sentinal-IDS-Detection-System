
import json
import threading
import time
from pathlib import Path
import importlib.util

from protocol_detection import ProtocolDetectionEngine

import sys

ENGINE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = ENGINE_DIR.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))
    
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
# THREAT SCORING
# --------------------------------------------------

class ThreatScoring:

    RULE_PROFILES = {
        "ARP_SPOOFING_SUSPECTED": (85, 90),
        "TCP_PORT_SCAN": (75, 90),
        "TCP_HIGH_CONNECTION_RATE": (65, 85),
        "HTTP_SUSPICIOUS_METHOD": (55, 85),
        "HTTP_PATH_TRAVERSAL": (85, 95),
        "FTP_BRUTE_FORCE_SUSPECTED": (85, 90),
        "SMTP_BRUTE_FORCE_SUSPECTED": (85, 90),
    }

    @staticmethod
    def calculate_score(
        event_type,
        confidence=80,
        frequency=50,
        context=50
    ):
        behaviour, default_confidence = (
            ThreatScoring.RULE_PROFILES.get(
                event_type,
                (30, 50)
            )
        )

        evidence = max(0, min(100, confidence))
        frequency = max(0, min(100, frequency))
        context = max(0, min(100, context))

        score = (
            behaviour * 0.40
            + evidence * 0.30
            + frequency * 0.20
            + context * 0.10
        )

        return round(max(0, min(100, score)), 2)

    @staticmethod
    def get_severity(score):

        if score >= 80:
            return "CRITICAL"
        elif score >= 60:
            return "HIGH"
        elif score >= 40:
            return "MEDIUM"
        elif score >= 20:
            return "LOW"
        return "INFO"


# --------------------------------------------------
# DETECTION ENGINE
# --------------------------------------------------

class DetectionEngine:

    def __init__(self, conflict_alert_cooldown=60):

        self.arp_table = {}
        self.reported_conflicts = {}

        self.conflict_alert_cooldown = conflict_alert_cooldown

        self.lock = threading.Lock()

        self.protocol_engine = ProtocolDetectionEngine()

    # --------------------------------------------------
    # EVENT CREATION
    # --------------------------------------------------

    def create_security_event(
        self,
        packet_event,
        event_type,
        detection_method,
        description,
        previous_mac=None,
        observed_mac=None,
        confidence=80
    ):

        score = ThreatScoring.calculate_score(
            event_type,
            confidence=confidence
        )

        severity = ThreatScoring.get_severity(score)

        # Never store application payload.
        safe_packet = {
            key: value
            for key, value in packet_event.items()
            if key != "application_payload"
        }

        packet_details = json.dumps(
            safe_packet,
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
    # ARP SPOOFING
    # --------------------------------------------------

    def detect_arp_spoofing(self, packet_event):

        if packet_event.get("protocol") != "ARP":
            return None

        if packet_event.get("arp_op") != 2:
            return None

        source_ip = packet_event.get("src_ip")
        source_mac = packet_event.get("src_mac")
        interface = packet_event.get("interface") or "UNKNOWN"

        if not source_ip or not source_mac:
            return None

        normalized_mac = source_mac.strip().lower()

        mapping_key = (interface, source_ip)
        current_time = time.monotonic()

        with self.lock:

            previous_mac = self.arp_table.get(mapping_key)

            if previous_mac is None:
                self.arp_table[mapping_key] = normalized_mac
                return None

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

            if (
                last_alert_time is not None
                and current_time - last_alert_time
                < self.conflict_alert_cooldown
            ):
                return None

            self.reported_conflicts[conflict_key] = current_time

        description = (
            f"Conflicting MAC advertisement detected for IP "
            f"{source_ip} on interface {interface}. "
            f"Previously observed MAC: {previous_mac}; "
            f"newly observed MAC: {normalized_mac}."
        )

        return self.create_security_event(
            packet_event,
            "ARP_SPOOFING_SUSPECTED",
            "ARP_MAPPING_CONFLICT",
            description,
            previous_mac,
            normalized_mac,
            confidence=90
        )

    # --------------------------------------------------
    # RUN DETECTION
    # --------------------------------------------------

    def detect_packet(self, packet_event):

        detected_events = []

        # Existing ARP detection.
        arp_event = self.detect_arp_spoofing(packet_event)

        if arp_event:
            detected_events.append(arp_event)

        # New protocol detection.
        protocol_alerts = self.protocol_engine.process_packet(
            packet_event
        )

        for alert in protocol_alerts:

            event = self.create_security_event(
                packet_event=packet_event,
                event_type=alert["event_type"],
                detection_method=alert["detection_method"],
                description=alert["description"],
                confidence=alert.get("confidence", 80)
            )

            detected_events.append(event)

        return detected_events

    # --------------------------------------------------
    # SAVE EVENTS
    # --------------------------------------------------

    def process_packet(self, packet_event):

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
                    f"[EVENT LOGGER ERROR] {error}",
                    flush=True
                )

        return saved_events


# --------------------------------------------------
# STANDALONE COMPATIBILITY
# --------------------------------------------------

_default_engine = DetectionEngine()


def detect_packet(packet_event):
    return _default_engine.process_packet(packet_event)
