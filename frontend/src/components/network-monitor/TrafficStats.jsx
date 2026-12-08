
import {
  Activity,
  Database,
  Layers,
  Radio,
} from 'lucide-react'

export default function TrafficStats({
  stats,
  connectionStatus,
}) {
  const isConnected = connectionStatus === 'CONNECTED'

  const statItems = [
    {
      title: 'Total Packets Captured',
      value: stats?.total_packets_captured ?? 0,
      icon: Activity,
      iconClass: 'traffic-stat-blue',
    },
    {
      title: 'Buffered Packets',
      value: stats?.buffered_packets ?? 0,
      icon: Database,
      iconClass: 'traffic-stat-purple',
    },
    {
      title: 'Buffer Capacity',
      value: stats?.buffer_capacity ?? 0,
      icon: Layers,
      iconClass: 'traffic-stat-orange',
    },
    {
      title: 'Capture Connection',
      value: connectionStatus || 'CONNECTING',
      icon: Radio,
      iconClass: isConnected
        ? 'traffic-stat-green'
        : 'traffic-stat-red',
      isStatus: true,
    },
  ]

  return (
    <section className="stats-grid traffic-stats-grid">
      {statItems.map((item) => {
        const Icon = item.icon

        return (
          <div className="stat-card" key={item.title}>
            <div className={`stat-icon ${item.iconClass}`}>
              <Icon size={21} />
            </div>

            <div className="traffic-stat-content">
              <p>{item.title}</p>

              <h3 className={item.isStatus ? 'traffic-status-value' : ''}>
                {item.isStatus ? (
                  <span
                    className={`traffic-status ${
                      isConnected ? 'connected' : 'disconnected'
                    }`}
                  >
                    <span className="traffic-status-dot" />
                    {item.value}
                  </span>
                ) : (
                  Number(item.value).toLocaleString()
                )}
              </h3>
            </div>
          </div>
        )
      })}
    </section>
  )
}
