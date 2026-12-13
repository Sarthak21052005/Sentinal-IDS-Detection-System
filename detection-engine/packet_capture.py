
import argparse
import json
import logging
import sys
import threading
from pathlib import Path

from scapy.all import sniff, get_if_list, AsyncSniffer


# --------------------------------------------------
# PROJECT IMPORT CONFIGURATION
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DETECTION_ENGINE_DIR = Path(__file__).resolve().parent

sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(DETECTION_ENGINE_DIR))

from packet_processor import process_packet
from detection_engine import DetectionEngine


# --------------------------------------------------
# LOGGING
# --------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

logger = logging.getLogger("SENTINAL.PacketCapture")


# --------------------------------------------------
# PACKET CAPTURE
# --------------------------------------------------

class PacketCapture:

    def __init__(
        self,
        interface="enp0s8",
        detection_engine=None,
        traffic_monitor=None
    ):

        self.interface = interface
        self.packet_count = 0

        self.detection_engine = (
            detection_engine
            if detection_engine is not None
            else DetectionEngine()
        )

        self.traffic_monitor = traffic_monitor

        self.sniffer = None

        self.counter_lock = threading.Lock()

    # --------------------------------------------------
    # SANITIZE PACKET
    # --------------------------------------------------

    @staticmethod
    def sanitize_event(event):
        """
        Remove sensitive application payload before
        traffic monitoring, logging and broadcasting.
        """

        safe_event = {
            key: value
            for key, value in event.items()
            if key != "application_payload"
        }

        return safe_event

    # --------------------------------------------------
    # PROCESS CAPTURED PACKET
    # --------------------------------------------------

    def process_captured_packet(self, packet):

        try:

            event = process_packet(
                packet,
                interface=self.interface
            )

            if event is None:
                return

            with self.counter_lock:
                self.packet_count += 1
                current_count = self.packet_count

            # First run detection while transient payload
            # is still available.
            security_events = self.detection_engine.process_packet(
                event
            )

            # Remove payload before exposing packet elsewhere.
            safe_event = self.sanitize_event(event)

            # Add sanitized packet to live traffic monitor.
            if self.traffic_monitor is not None:
                self.traffic_monitor.add_packet(safe_event)

            # Packet logging.
            logger.info(
                "Packet #%s | Interface: %s | %s | %s -> %s",
                current_count,
                self.interface,
                safe_event.get("protocol", "UNKNOWN"),
                safe_event.get("src_ip") or "-",
                safe_event.get("dst_ip") or "-"
            )

            # Security alerts.
            for security_event in security_events:

                logger.warning(
                    "THREAT DETECTED | %s | Severity: %s | "
                    "Score: %s | Database ID: %s",
                    security_event.get("event_type"),
                    security_event.get("severity"),
                    security_event.get("threat_score"),
                    security_event.get("database_id")
                )

            # Debug logging without sensitive payload.
            logger.debug(
                "Normalized packet: %s",
                json.dumps(safe_event, indent=2, default=str)
            )

        except Exception:

            logger.exception(
                "Packet processing failed on interface %s",
                self.interface
            )

    # --------------------------------------------------
    # VALIDATE INTERFACE
    # --------------------------------------------------

    def _validate_interface(self):

        available_interfaces = get_if_list()

        if self.interface not in available_interfaces:

            raise ValueError(
                f"Interface '{self.interface}' not found. "
                f"Available interfaces: {available_interfaces}"
            )

    # --------------------------------------------------
    # START BACKGROUND CAPTURE
    # --------------------------------------------------

    def start_background(self):

        self._validate_interface()

        if self.sniffer is not None and self.sniffer.running:

            logger.warning(
                "Capture already running on %s",
                self.interface
            )

            return

        logger.info(
            "Starting background packet capture on %s",
            self.interface
        )

        self.sniffer = AsyncSniffer(
            iface=self.interface,
            prn=self.process_captured_packet,
            store=False
        )

        try:

            self.sniffer.start()

            logger.info(
                "Background capture started on %s",
                self.interface
            )

        except Exception:

            self.sniffer = None

            logger.exception(
                "Could not start capture on %s",
                self.interface
            )

            raise

    # --------------------------------------------------
    # STOP BACKGROUND CAPTURE
    # --------------------------------------------------

    def stop_background(self):

        if self.sniffer is None:
            return

        if self.sniffer.running:

            logger.info(
                "Stopping capture on %s",
                self.interface
            )

            self.sniffer.stop()

        logger.info(
            "Capture stopped on %s. Total packets: %s",
            self.interface,
            self.packet_count
        )

        self.sniffer = None

    # --------------------------------------------------
    # STANDALONE CAPTURE
    # --------------------------------------------------

    def start_capture(self, count=0):

        self._validate_interface()

        logger.info(
            "Starting SENTINAL capture on %s",
            self.interface
        )

        try:

            sniff(
                iface=self.interface,
                prn=self.process_captured_packet,
                store=False,
                count=count
            )

        except KeyboardInterrupt:

            logger.info("Capture stopped by user.")

        except PermissionError:

            logger.exception(
                "Packet capture requires appropriate privileges."
            )

            raise

        finally:

            logger.info(
                "Capture stopped. Total packets: %s",
                self.packet_count
            )


# --------------------------------------------------
# COMMAND LINE
# --------------------------------------------------

def main():

    parser = argparse.ArgumentParser(
        description="SENTINAL live packet capture"
    )

    parser.add_argument(
        "--interface",
        default="enp0s8"
    )

    parser.add_argument(
        "--count",
        type=int,
        default=0
    )

    args = parser.parse_args()

    if args.count < 0:
        parser.error("--count cannot be negative")

    capture = PacketCapture(
        interface=args.interface
    )

    capture.start_capture(
        count=args.count
    )


if __name__ == "__main__":
    main()
