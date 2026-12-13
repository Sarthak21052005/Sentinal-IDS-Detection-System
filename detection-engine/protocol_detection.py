
import re
import time
import threading
from collections import defaultdict, deque


class ProtocolDetectionEngine:

    def __init__(self):
        self.lock = threading.Lock()

        self.window_seconds = 10
        self.cooldown_seconds = 30

        self.syn_history = defaultdict(deque)
        self.connection_history = defaultdict(deque)
        self.ftp_failures = defaultdict(deque)
        self.smtp_failures = defaultdict(deque)

        self.last_alert = {}

        self.syn_port_threshold = 12
        self.connection_threshold = 40
        self.auth_failure_threshold = 5

    def _record(self, history, key, value, window):
        now = time.monotonic()

        with self.lock:
            entries = history[key]
            entries.append((now, value))

            while entries and now - entries[0][0] > window:
                entries.popleft()

            return list(entries)

    def _alert(self, rule_id, event, description, confidence):
        source_ip = event.get("src_ip")

        if not source_ip:
            return None

        key = (rule_id, source_ip)
        now = time.monotonic()

        with self.lock:
            previous = self.last_alert.get(key, 0)

            if now - previous < self.cooldown_seconds:
                return None

            self.last_alert[key] = now

        return {
            "event_type": rule_id,
            "detection_method": "PROTOCOL_RULE",
            "description": description,
            "confidence": confidence,
            "source_ip": source_ip,
            "destination_ip": event.get("dst_ip"),
            "protocol": event.get("protocol"),
            "interface": event.get("interface"),
            "packet_details": event
        }

    @staticmethod
    def _has_flag(flags, flag):
        if isinstance(flags, str):
            return flag in flags

        if isinstance(flags, int):
            values = {
                "F": 0x01,
                "S": 0x02,
                "R": 0x04,
                "P": 0x08,
                "A": 0x10,
                "U": 0x20
            }
            return bool(flags & values.get(flag, 0))

        return False

    # --------------------------------------------------
    # TCP SCANNING
    # --------------------------------------------------

    def detect_tcp(self, event):
        alerts = []

        if event.get("transport_protocol") != "TCP":
            return alerts

        if not self._has_flag(event.get("tcp_flags"), "S"):
            return alerts

        if self._has_flag(event.get("tcp_flags"), "A"):
            return alerts

        source_ip = event.get("src_ip")
        destination_ip = event.get("dst_ip")
        destination_port = event.get("dst_port")

        if not source_ip or not destination_ip:
            return alerts

        entries = self._record(
            self.syn_history,
            source_ip,
            (destination_ip, destination_port),
            self.window_seconds
        )

        unique_ports = {
            value[1]
            for _, value in entries
            if value[0] == destination_ip
            and value[1] is not None
        }

        if len(unique_ports) >= self.syn_port_threshold:
            alert = self._alert(
                "TCP_PORT_SCAN",
                event,
                (
                    f"Source contacted {len(unique_ports)} "
                    f"different TCP ports on {destination_ip} "
                    f"within {self.window_seconds} seconds."
                ),
                90
            )

            if alert:
                alerts.append(alert)

        if len(entries) >= self.connection_threshold:
            alert = self._alert(
                "TCP_HIGH_CONNECTION_RATE",
                event,
                (
                    f"Source generated {len(entries)} TCP SYN "
                    f"packets within {self.window_seconds} seconds."
                ),
                85
            )

            if alert:
                alerts.append(alert)

        return alerts

    # --------------------------------------------------
    # HTTP DETECTION
    # --------------------------------------------------

    def detect_http(self, event):
        payload = event.get("application_payload")

        if not payload:
            return []

        if isinstance(payload, bytes):
            payload = payload.decode("utf-8", errors="ignore")

        request_line = payload.splitlines()[0] if payload.splitlines() else ""

        match = re.match(
            r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE|CONNECT|TRACK)\s+(\S+)\s+HTTP/\d(?:\.\d)?$",
            request_line,
            re.IGNORECASE
        )

        if not match:
            return []

        method = match.group(1).upper()
        path = match.group(2)

        if method in ("TRACE", "TRACK"):
            alert = self._alert(
                "HTTP_SUSPICIOUS_METHOD",
                event,
                f"Suspicious HTTP method {method} observed.",
                85
            )

            return [alert] if alert else []

        decoded_path = path.lower()

        patterns = (
            "../",
            "%2e%2e",
            "%252e%252e",
            "/etc/passwd",
            "boot.ini"
        )

        if any(pattern in decoded_path for pattern in patterns):
            alert = self._alert(
                "HTTP_PATH_TRAVERSAL",
                event,
                f"Potential path traversal pattern observed: {path}",
                95
            )

            return [alert] if alert else []

        return []

    # --------------------------------------------------
    # FTP DETECTION
    # --------------------------------------------------

    def detect_ftp(self, event):
        payload = event.get("application_payload")

        if not payload:
            return []

        source_port = event.get("src_port")
        destination_port = event.get("dst_port")

        # FTP control responses generally originate from port 21.
        if source_port != 21:
            return []

        if isinstance(payload, bytes):
            payload = payload.decode("utf-8", errors="ignore")

        payload = payload.strip()

        if not re.match(r"^530(?:\s|-)", payload):
            return []

        source_ip = event.get("dst_ip")
        if not source_ip:
            return []

        entries = self._record(
            self.ftp_failures,
            source_ip,
            destination_port,
            60
        )

        if len(entries) >= self.auth_failure_threshold:
            alert = self._alert(
                "FTP_BRUTE_FORCE_SUSPECTED",
                event,
                (
                    f"Repeated FTP authentication failure "
                    f"responses observed for client {source_ip}."
                ),
                90
            )

            return [alert] if alert else []

        return []

    # --------------------------------------------------
    # SMTP DETECTION
    # --------------------------------------------------

    def detect_smtp(self, event):
        payload = event.get("application_payload")

        if not payload:
            return []

        source_port = event.get("src_port")

        # SMTP authentication failure responses originate
        # from the mail server.
        if source_port not in (25, 465, 587):
            return []

        if isinstance(payload, bytes):
            payload = payload.decode("utf-8", errors="ignore")

        payload = payload.strip()

        if not re.match(r"^(535|534)(?:\s|-)", payload):
            return []

        source_ip = event.get("dst_ip")
        if not source_ip:
            return []

        entries = self._record(
            self.smtp_failures,
            source_ip,
            event.get("dst_port"),
            60
        )

        if len(entries) >= self.auth_failure_threshold:
            alert = self._alert(
                "SMTP_BRUTE_FORCE_SUSPECTED",
                event,
                (
                    f"Repeated SMTP authentication failure "
                    f"responses observed for client {source_ip}."
                ),
                90
            )

            return [alert] if alert else []

        return []

    # --------------------------------------------------
    # MAIN RULE PROCESSOR
    # --------------------------------------------------

    def process_packet(self, event):
        alerts = []

        protocol = str(event.get("protocol", "")).upper()
        source_port = event.get("src_port")
        destination_port = event.get("dst_port")

        if protocol == "TCP":
            alerts.extend(self.detect_tcp(event))

        # HTTP: plaintext HTTP request inspection.
        if destination_port == 80 or source_port == 80:
            alerts.extend(self.detect_http(event))

        # FTP: inspect control channel.
        if destination_port == 21 or source_port == 21:
            alerts.extend(self.detect_ftp(event))

        # SMTP: inspect plaintext SMTP responses.
        if (
            destination_port in (25, 587)
            or source_port in (25, 587)
        ):
            alerts.extend(self.detect_smtp(event))

        return alerts
