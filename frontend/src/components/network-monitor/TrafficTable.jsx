
function formatTimestamp(timestamp) {
  if (!timestamp) return '—'

  const date = new Date(timestamp)

  if (Number.isNaN(date.getTime())) return '—'

  return date.toLocaleTimeString()
}

function formatEndpoint(ip, port) {
  if (!ip) return '—'

  return port ? `${ip}:${port}` : ip
}

export default function TrafficTable({
  packets,
  selectedPacket,
  onSelectPacket,
  loading,
}) {
  if (loading && packets.length === 0) {
    return (
      <div className="traffic-table-message">
        Loading captured packets...
      </div>
    )
  }

  if (packets.length === 0) {
    return (
      <div className="traffic-table-message">
        No packets match the current filters.
      </div>
    )
  }

  return (
    <div className="table-wrapper traffic-table-wrapper">
      <table className="traffic-table">
        <thead>
          <tr>
            <th>No.</th>
            <th>Time</th>
            <th>Source</th>
            <th>Destination</th>
            <th>Protocol</th>
            <th>Length</th>
            <th>Interface</th>
          </tr>
        </thead>

        <tbody>
          {packets.map((packet, index) => {
            const isSelected =
              selectedPacket?.traffic_id === packet.traffic_id

            return (
              <tr
                key={packet.traffic_id}
                className={`clickable-row ${
                  isSelected ? 'traffic-row-selected' : ''
                }`}
                onClick={() => onSelectPacket(packet)}
              >
                <td>{packet.traffic_id ?? index + 1}</td>

                <td className="traffic-time">
                  {formatTimestamp(packet.timestamp)}
                </td>

                <td className="traffic-endpoint">
                  {formatEndpoint(packet.src_ip, packet.src_port)}
                </td>

                <td className="traffic-endpoint">
                  {formatEndpoint(packet.dst_ip, packet.dst_port)}
                </td>

                <td>
                  <span className="traffic-protocol">
                    {packet.protocol || 'OTHER'}
                  </span>
                </td>

                <td>
                  {packet.packet_size != null
                    ? `${packet.packet_size} B`
                    : '—'}
                </td>

                <td>{packet.interface || '—'}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
