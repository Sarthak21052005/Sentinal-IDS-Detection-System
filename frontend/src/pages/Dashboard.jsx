
import {
  Activity,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  RefreshCw,
  Radio,
  Globe,
  Server,
  Mail,
  Network,
  LockKeyhole,
} from 'lucide-react'

import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'

import useEvents from '../hooks/useEvents'
import { formatEventTimestamp } from '../utils/dateUtils'

const PROTOCOLS = [
  { name: 'TCP', icon: Network, types: ['TCP_PORT_SCAN', 'TCP_HIGH_CONNECTION_RATE'] },
  { name: 'HTTP', icon: Globe, types: ['HTTP_SUSPICIOUS_METHOD', 'HTTP_PATH_TRAVERSAL'] },
  { name: 'FTP', icon: Server, types: ['FTP_BRUTE_FORCE_SUSPECTED'] },
  { name: 'SMTP', icon: Mail, types: ['SMTP_BRUTE_FORCE_SUSPECTED'] },
  { name: 'ARP', icon: ShieldCheck, types: ['ARP_SPOOFING_SUSPECTED'] },
]

const DETECTION_LABELS = {
  TCP_PORT_SCAN: 'TCP Port Scan',
  TCP_HIGH_CONNECTION_RATE: 'TCP High Connection Rate',
  HTTP_SUSPICIOUS_METHOD: 'HTTP Suspicious Method',
  HTTP_PATH_TRAVERSAL: 'HTTP Path Traversal',
  FTP_BRUTE_FORCE_SUSPECTED: 'FTP Brute Force',
  SMTP_BRUTE_FORCE_SUSPECTED: 'SMTP Brute Force',
  ARP_SPOOFING_SUSPECTED: 'ARP Spoofing',
}

export default function Dashboard() {
  const { events, loading, error, refreshEvents } = useEvents()
  const [refreshing, setRefreshing] = useState(false)
  const navigate = useNavigate()

  const statistics = useMemo(() => {
    const count = (severity) =>
      events.filter(
        (event) => event.severity?.toUpperCase() === severity
      ).length

    return [
      { label: 'Total Events', value: events.length, icon: Activity },
      { label: 'Critical', value: count('CRITICAL'), icon: ShieldAlert },
      { label: 'High', value: count('HIGH'), icon: AlertTriangle },
      { label: 'Medium', value: count('MEDIUM'), icon: Activity },
      { label: 'Low', value: count('LOW'), icon: ShieldCheck },
    ]
  }, [events])

  const protocolStats = useMemo(() => {
    return PROTOCOLS.map((protocol) => ({
      ...protocol,
      count: events.filter((event) =>
        protocol.types.includes(event.event_type)
      ).length,
    }))
  }, [events])

  const detectionStats = useMemo(() => {
    const counts = {}

    events.forEach((event) => {
      const type = event.event_type
      counts[type] = (counts[type] || 0) + 1
    })

    return Object.entries(counts)
      .map(([type, count]) => ({
        type,
        label: DETECTION_LABELS[type] || type,
        count,
      }))
      .sort((a, b) => b.count - a.count)
  }, [events])

  const handleRefresh = async () => {
    setRefreshing(true)
    try {
      await refreshEvents()
    } finally {
      setRefreshing(false)
    }
  }

  const openIncident = (eventId) => {
    navigate(`/events/${eventId}`)
  }

  const maxDetectionCount = Math.max(
    1,
    ...detectionStats.map((item) => item.count)
  )

  return (
    <div className="page-content dashboard-page">
      <div className="page-heading">
        <div>
          <h2>Security Dashboard</h2>
          <p>Overview of SENTINAL security monitoring and threat detection.</p>
        </div>

        <button
          className="primary-button"
          onClick={handleRefresh}
          disabled={loading || refreshing}
        >
          <RefreshCw
            size={16}
            className={refreshing ? 'spin' : ''}
          />
          {refreshing ? 'Refreshing...' : 'Refresh Events'}
        </button>
      </div>

      <div className="monitoring-status">
        <div className="monitoring-indicator">
          <Radio size={17} />
          <span>Live Event Monitoring</span>
        </div>
        <span className="monitoring-frequency">
          Auto-refresh every 5 seconds
        </span>
      </div>

      {error && (
        <div className="error-message">
          Backend connection error: {error}
        </div>
      )}

      {/* Security Statistics */}
      <div className="stats-grid dashboard-stats-grid">
        {statistics.map((stat) => {
          const Icon = stat.icon

          return (
            <div className="stat-card" key={stat.label}>
              <div className="stat-icon">
                <Icon size={23} />
              </div>
              <div>
                <p>{stat.label}</p>
                <h3>{loading ? '...' : stat.value}</h3>
              </div>
            </div>
          )
        })}
      </div>

      {/* Protocol Distribution */}
      <section className="content-card dashboard-section">
        <div className="section-heading">
          <div>
            <h3>Detection by Protocol</h3>
            <p>Distribution of detected security events by protocol family.</p>
          </div>
        </div>

        <div className="protocol-grid">
          {protocolStats.map((item) => {
            const Icon = item.icon

            return (
              <div className="protocol-card" key={item.name}>
                <div className="protocol-card-icon">
                  <Icon size={21} />
                </div>
                <div>
                  <span>{item.name}</span>
                  <strong>{loading ? '...' : item.count}</strong>
                  <small>Detected events</small>
                </div>
              </div>
            )
          })}
        </div>
      </section>

      {/* Detection Rule Distribution */}
      <section className="content-card dashboard-section">
        <div className="section-heading">
          <div>
            <h3>Detection Rule Activity</h3>
            <p>Security events grouped by the rule that triggered them.</p>
          </div>

          <button
            className="secondary-button"
            onClick={() => navigate('/threat-detection')}
          >
            View Detection Rules
          </button>
        </div>

        {loading ? (
          <p className="muted-text">Loading detection statistics...</p>
        ) : detectionStats.length === 0 ? (
          <p className="muted-text">No detection activity recorded yet.</p>
        ) : (
          <div className="detection-bars">
            {detectionStats.map((item) => (
              <div className="detection-bar-item" key={item.type}>
                <div className="detection-bar-label">
                  <span>{item.label}</span>
                  <strong>{item.count}</strong>
                </div>
                <div className="detection-bar-track">
                  <div
                    className="detection-bar-fill"
                    style={{
                      width: `${(item.count / maxDetectionCount) * 100}%`,
                    }}
                  />
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Recent Events */}
      <section className="content-card dashboard-section">
        <div className="section-heading">
          <div>
            <h3>Recent Security Events</h3>
            <p>Latest security events retrieved from the SENTINAL backend.</p>
          </div>

          <button
            className="secondary-button"
            onClick={() => navigate('/events')}
          >
            View All Events
          </button>
        </div>

        {loading ? (
          <p className="muted-text">Loading events...</p>
        ) : events.length === 0 ? (
          <p className="muted-text">
            No security events have been recorded.
          </p>
        ) : (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Event</th>
                  <th>Source IP</th>
                  <th>Destination IP</th>
                  <th>Protocol</th>
                  <th>Score</th>
                  <th>Severity</th>
                  <th>Timestamp</th>
                </tr>
              </thead>

              <tbody>
                {events.slice(0, 8).map((event) => (
                  <tr
                    key={event.id}
                    onClick={() => openIncident(event.id)}
                    className="clickable-row"
                    title="View incident details"
                  >
                    <td>
                      {DETECTION_LABELS[event.event_type] || event.event_type}
                    </td>
                    <td>{event.source_ip || '-'}</td>
                    <td>{event.destination_ip || '-'}</td>
                    <td>{event.protocol || '-'}</td>
                    <td>{event.threat_score ?? 0}/100</td>
                    <td>
                      <span
                        className={`severity ${(event.severity || 'INFO').toLowerCase()}`}
                      >
                        {event.severity || 'INFO'}
                      </span>
                    </td>
                    <td>
                      {formatEventTimestamp(event.timestamp)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )
}
