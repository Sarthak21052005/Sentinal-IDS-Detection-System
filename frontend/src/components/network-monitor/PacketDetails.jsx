
import { X, Activity } from 'lucide-react'

function DetailRow({ label, value }) {
  return (
    <div className="packet-detail-row">
      <span>{label}</span>
      <strong>{value ?? '—'}</strong>
    </div>
  )
}

function DetailSection({ title, children }) {
  return (
    <section className="packet-detail-section">
      <h4>{title}</h4>
      <div className="packet-detail-content">
        {children}
      </div>
    </section>
  )
}

export default function PacketDetails({
  packet,
  onClose,
}) {
  if (!packet) {
    return (
      <div className="packet-details-empty">
        <Activity size={32} />
        <p>Select a packet to inspect its details.</p>
      </div>
    )
  }

  const dns = packet.dns
  const answers = dns?.answers || []

  return (
    <aside className="packet-details-panel">
      <div className="packet-details-heading">
        <div>
          <h3>Packet Details</h3>
          <p>Packet #{packet.traffic_id ?? '—'}</p>
        </div>

        <button
          type="button"
          className="packet-details-close"
          onClick={onClose}
          aria-label="Close packet details"
        >
          <X size={18} />
        </button>
      </div>

      <DetailSection title="General Information">
        <DetailRow label="Timestamp" value={packet.timestamp} />
        <DetailRow label="Protocol" value={packet.protocol} />
        <DetailRow label="Packet Size" value={
          packet.packet_size != null
            ? `${packet.packet_size} bytes`
            : '—'
        } />
        <DetailRow label="Interface" value={packet.interface} />
        <DetailRow label="IP Version" value={packet.ip_version} />
      </DetailSection>

      <DetailSection title="Ethernet Information">
        <DetailRow label="Source MAC" value={packet.src_mac} />
        <DetailRow label="Destination MAC" value={packet.dst_mac} />
      </DetailSection>

      <DetailSection title="Network Information">
        <DetailRow label="Source IP" value={packet.src_ip} />
        <DetailRow label="Destination IP" value={packet.dst_ip} />
        <DetailRow label="TTL / Hop Limit" value={packet.ttl} />
      </DetailSection>

      <DetailSection title="Transport Information">
        <DetailRow
          label="Transport Protocol"
          value={packet.transport_protocol}
        />
        <DetailRow label="Source Port" value={packet.src_port} />
        <DetailRow label="Destination Port" value={packet.dst_port} />
        <DetailRow label="TCP Flags" value={packet.tcp_flags} />
      </DetailSection>

      {packet.arp_op != null && (
        <DetailSection title="ARP Information">
          <DetailRow label="Operation" value={packet.arp_op} />
          <DetailRow label="Sender IP" value={packet.arp_psrc} />
          <DetailRow label="Target IP" value={packet.arp_pdst} />
          <DetailRow label="Sender MAC" value={packet.arp_hwsrc} />
          <DetailRow label="Target MAC" value={packet.arp_hwdst} />
        </DetailSection>
      )}

      {dns && (
        <DetailSection title="DNS Information">
          <DetailRow label="Transaction ID" value={dns.transaction_id} />
          <DetailRow
            label="Message Type"
            value={dns.is_response ? 'Response' : 'Query'}
          />
          <DetailRow label="Query Name" value={dns.query_name} />
          <DetailRow label="Query Type" value={dns.query_type} />
          <DetailRow label="Response Code" value={dns.response_code} />

          {answers.length > 0 && (
            <div className="packet-dns-answers">
              <strong>DNS Answers</strong>

              {answers.map((answer, index) => (
                <div key={index} className="packet-dns-answer">
                  <span>{answer.name}</span>
                  <span>{answer.type}</span>
                  <span>{answer.data}</span>
                </div>
              ))}
            </div>
          )}
        </DetailSection>
      )}

      {packet.icmp_type != null && (
        <DetailSection title="ICMP Information">
          <DetailRow label="ICMP Type" value={packet.icmp_type} />
          <DetailRow label="ICMP Code" value={packet.icmp_code} />
        </DetailSection>
      )}
    </aside>
  )
}
