
import argparse
import json
import logging
import sys
import threading
from pathlib import Path

from scapy.all import sniff, get_if_list, AsyncSniffer


# --------------------------------------------------
# Project Import Configuration
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DETECTION_ENGINE_DIR = Path(__file__).resolve().parent

sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(DETECTION_ENGINE_DIR))

from packet_processor import process_packet
from detection_engine import DetectionEngine


# --------------------------------------------------
# Logging Configuration
# --------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

logger = logging.getLogger("SENTINAL.PacketCapture")


# --------------------------------------------------
# Packet Capture Class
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

        # Shared detection engine across monitored interfaces.
        self.detection_engine = (
            detection_engine
            if detection_engine is not None
            else DetectionEngine()
        )

        # Shared traffic monitor across monitored interfaces.
        self.traffic_monitor = traffic_monitor

        # Background capture instance.
        self.sniffer = None

        # Protect packet counter during concurrent processing.
        self.counter_lock = threading.Lock()

    # --------------------------------------------------
    # Process Captured Packet
    # --------------------------------------------------

    def process_captured_packet(self, packet):
        """
        Normalize a captured packet, add it to the live traffic
        monitor, and run security detection.
        """

        try:

            # Normalize packet and attach interface information.
            event = process_packet(
                packet,
                interface=self.interface
            )

            if event is None:
                return

            # Update packet counter safely.
            with self.counter_lock:

                self.packet_count += 1
                current_count = self.packet_count

            # --------------------------------------------------
            # Add Packet to Live Traffic Monitor
            # --------------------------------------------------

            if self.traffic_monitor is not None:

                self.traffic_monitor.add_packet(event)

            # --------------------------------------------------
            # Log Captured Packet
            # --------------------------------------------------

            protocol = event.get("protocol", "UNKNOWN")
            source_ip = event.get("src_ip") or "-"
            destination_ip = event.get("dst_ip") or "-"

            logger.info(
                "Packet #%s | Interface: %s | %s | %s -> %s",
                current_count,
                self.interface,
                protocol,
                source_ip,
                destination_ip
            )

            # --------------------------------------------------
            # Run Security Detection
            # --------------------------------------------------

            security_events = self.detection_engine.process_packet(event)

            # DetectionEngine returns a list of saved events.
            for security_event in security_events:

                logger.warning(
                    "THREAT DETECTED | %s | Severity: %s | "
                    "Score: %s | Database ID: %s",
                    security_event.get("event_type"),
                    security_event.get("severity"),
                    security_event.get("threat_score"),
                    security_event.get("database_id")
                )

            # --------------------------------------------------
            # Debug Packet Information
            # --------------------------------------------------

            logger.debug(
                "Normalized packet: %s",
                json.dumps(event, indent=2, default=str)
            )

        except Exception:

            logger.exception(
                "Packet processing failed on interface %s",
                self.interface
            )

    # --------------------------------------------------
    # Validate Network Interface
    # --------------------------------------------------

    def _validate_interface(self):
        """Verify that the requested network interface exists."""

        available_interfaces = get_if_list()

        if self.interface not in available_interfaces:

            raise ValueError(
                f"Interface '{self.interface}' not found. "
                f"Available interfaces: {available_interfaces}"
            )

    # --------------------------------------------------
    # Start Background Capture
    # --------------------------------------------------

    def start_background(self):
        """
        Start non-blocking packet capture.

        Used by FastAPI lifespan.
        """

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
                "Background packet capture started on %s",
                self.interface
            )

        except Exception:

            self.sniffer = None

            logger.exception(
                "Could not start packet capture on %s",
                self.interface
            )

            raise

    # --------------------------------------------------
    # Stop Background Capture
    # --------------------------------------------------

    def stop_background(self):
        """Stop background packet capture gracefully."""

        if self.sniffer is None:
            return

        if self.sniffer.running:

            logger.info(
                "Stopping packet capture on %s",
                self.interface
            )

            try:

                self.sniffer.stop()

            except Exception:

                logger.exception(
                    "Error stopping packet capture on %s",
                    self.interface
                )

                raise

        logger.info(
            "Capture stopped on %s. Total packets processed: %s",
            self.interface,
            self.packet_count
        )

        self.sniffer = None

    # --------------------------------------------------
    # Standalone Blocking Capture
    # --------------------------------------------------

    def start_capture(self, count=0):
        """
        Start blocking packet capture.

        Used by the standalone CLI.

        count=0 means unlimited capture.
        """

        self._validate_interface()

        logger.info(
            "Starting SENTINAL packet capture on %s",
            self.interface
        )

        logger.info(
            "Capture limit: %s",
            count if count > 0 else "Unlimited"
        )

        try:

            sniff(
                iface=self.interface,
                prn=self.process_captured_packet,
                store=False,
                count=count
            )

        except KeyboardInterrupt:

            logger.info("Packet capture stopped by user.")

        except PermissionError:

            logger.exception(
                "Permission denied. Packet capture requires "
                "appropriate network capture privileges."
            )

            raise

        finally:

            logger.info(
                "Capture stopped. Total packets processed: %s",
                self.packet_count
            )


# --------------------------------------------------
# Command-Line Interface
# --------------------------------------------------

def main():

    parser = argparse.ArgumentParser(
        description="SENTINAL live packet capture"
    )

    parser.add_argument(
        "--interface",
        default="enp0s8",
        help="Network interface to monitor"
    )

    parser.add_argument(
        "--count",
        type=int,
        default=0,
        help="Number of packets to capture (0 = unlimited)"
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
