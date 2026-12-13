
from datetime import datetime, timezone

from scapy.all import (
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP,
    ARP,
    DNS,
    DNSQR,
    DNSRR,
    Ether,
    Raw,
)

from scapy.layers.inet6 import _ICMPv6


# --------------------------------------------------
# Protocol Identification
# --------------------------------------------------

def get_protocol(packet):
    """Identify the primary protocol carried by a packet."""

    if ARP in packet:
        return "ARP"

    if DNS in packet:
        return "DNS"

    if TCP in packet:
        return "TCP"

    if UDP in packet:
        return "UDP"

    if ICMP in packet or _ICMPv6 in packet:
        return "ICMP"

    if IPv6 in packet:
        return "IPv6"

    if IP in packet:
        return "IP"

    return "OTHER"


# --------------------------------------------------
# Capture Timestamp
# --------------------------------------------------

def get_packet_timestamp(packet):
    """Get the original Scapy packet capture timestamp."""

    try:
        return datetime.fromtimestamp(
            float(packet.time),
            tz=timezone.utc
        ).isoformat()

    except (AttributeError, TypeError, ValueError, OverflowError):
        return datetime.now(timezone.utc).isoformat()


# --------------------------------------------------
# DNS Information
# --------------------------------------------------

def get_dns_details(packet):
    """Extract DNS query and response information."""

    if DNS not in packet:
        return None

    dns = packet[DNS]

    query_name = None
    query_type = None
    answers = []

    if DNSQR in packet:
        query = packet[DNSQR]

        query_name = query.qname.decode(
            "utf-8",
            errors="replace"
        ).rstrip(".")

        query_type = query.qtype

    if dns.ancount:
        current = dns.an

        for _ in range(dns.ancount):

            if not isinstance(current, DNSRR):
                break

            answers.append({
                "name": current.rrname.decode(
                    "utf-8",
                    errors="replace"
                ).rstrip(".") if isinstance(
                    current.rrname, bytes
                ) else str(current.rrname).rstrip("."),

                "type": current.type,
                "data": str(current.rdata),
            })

            current = current.payload

    return {
        "transaction_id": dns.id,
        "is_response": bool(dns.qr),
        "query_name": query_name,
        "query_type": query_type,
        "response_code": dns.rcode,
        "answers": answers,
    }


# --------------------------------------------------
# Application Payload Extraction
# --------------------------------------------------

def get_application_payload(packet):
    """
    Extract a limited TCP application payload for
    protocol inspection.

    Used by:
        HTTP
        FTP
        SMTP

    This is packet-level extraction, not TCP stream
    reassembly. Encrypted traffic is not inspected.

    WARNING:
        Payload may contain sensitive information.
        It must never be persisted or broadcast.
    """

    if TCP not in packet or Raw not in packet:
        return None

    try:
        raw_payload = bytes(packet[Raw].load)

        if not raw_payload:
            return None

        # Limit processing size.
        raw_payload = raw_payload[:4096]

        return raw_payload.decode(
            "utf-8",
            errors="replace"
        )

    except (TypeError, ValueError, AttributeError):
        return None


# --------------------------------------------------
# Main Packet Processor
# --------------------------------------------------

def process_packet(packet, interface=None):
    """
    Convert a Scapy packet into normalized SENTINAL metadata.

    Returns:
        Normalized packet dictionary, or None for
        unsupported packets.
    """

    # Support ARP, IPv4 and IPv6.
    if not (
        packet.haslayer(IP)
        or packet.haslayer(IPv6)
        or packet.haslayer(ARP)
    ):
        return None

    packet_event = {

        # Capture information
        "timestamp": get_packet_timestamp(packet),
        "interface": interface or "UNKNOWN",

        # Protocol information
        "protocol": get_protocol(packet),
        "ip_version": None,
        "transport_protocol": None,

        # Network addressing
        "src_ip": None,
        "dst_ip": None,

        # Ethernet addressing
        "src_mac": None,
        "dst_mac": None,

        # Transport ports
        "src_port": None,
        "dst_port": None,

        # Packet information
        "packet_size": len(packet),
        "ttl": None,

        # TCP information
        "tcp_flags": None,

        # ICMP information
        "icmp_type": None,
        "icmp_code": None,

        # ARP information
        "arp_op": None,
        "arp_hwsrc": None,
        "arp_hwdst": None,
        "arp_psrc": None,
        "arp_pdst": None,

        # DNS information
        "dns": None,

        # Transient application inspection
        "application_payload": None,
    }

    # --------------------------------------------------
    # Ethernet Information
    # --------------------------------------------------

    if Ether in packet:

        ethernet = packet[Ether]

        packet_event["src_mac"] = ethernet.src
        packet_event["dst_mac"] = ethernet.dst

    # --------------------------------------------------
    # ARP Information
    # --------------------------------------------------

    if ARP in packet:

        arp = packet[ARP]

        packet_event.update({

            "src_ip": arp.psrc,
            "dst_ip": arp.pdst,

            "src_mac": arp.hwsrc,
            "dst_mac": arp.hwdst,

            "arp_op": int(arp.op),

            "arp_hwsrc": arp.hwsrc,
            "arp_hwdst": arp.hwdst,

            "arp_psrc": arp.psrc,
            "arp_pdst": arp.pdst,
        })

    # --------------------------------------------------
    # IPv4 Information
    # --------------------------------------------------

    elif IP in packet:

        ip = packet[IP]

        packet_event.update({

            "src_ip": ip.src,
            "dst_ip": ip.dst,

            "ip_version": 4,
            "ttl": ip.ttl,
        })

    # --------------------------------------------------
    # IPv6 Information
    # --------------------------------------------------

    elif IPv6 in packet:

        ip = packet[IPv6]

        packet_event.update({

            "src_ip": ip.src,
            "dst_ip": ip.dst,

            "ip_version": 6,
            "ttl": ip.hlim,
        })

    # --------------------------------------------------
    # TCP Information
    # --------------------------------------------------

    if TCP in packet:

        tcp = packet[TCP]

        packet_event.update({

            "transport_protocol": "TCP",

            "src_port": int(tcp.sport),
            "dst_port": int(tcp.dport),

            "tcp_flags": str(tcp.flags),
        })

        # Extract application payload for detection.
        packet_event["application_payload"] = (
            get_application_payload(packet)
        )

    # --------------------------------------------------
    # UDP Information
    # --------------------------------------------------

    elif UDP in packet:

        udp = packet[UDP]

        packet_event.update({

            "transport_protocol": "UDP",

            "src_port": int(udp.sport),
            "dst_port": int(udp.dport),
        })

    # --------------------------------------------------
    # ICMP Information
    # --------------------------------------------------

    if ICMP in packet:

        icmp = packet[ICMP]

        packet_event.update({

            "icmp_type": int(icmp.type),
            "icmp_code": int(icmp.code),
        })

    elif _ICMPv6 in packet:

        icmp = packet[_ICMPv6]

        packet_event.update({

            "icmp_type": int(icmp.type),
            "icmp_code": int(icmp.code),
        })

    # --------------------------------------------------
    # DNS Information
    # --------------------------------------------------

    packet_event["dns"] = get_dns_details(packet)

    return packet_event
