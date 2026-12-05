
import {
  Activity,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
} from 'lucide-react'

import useEvents from '../hooks/useEvents'

export default function Dashboard() {
  const { events, loading, error, refreshEvents } = useEvents()

  const highEvents = events.filter(
    (event) => ['HIGH', 'CRITICAL'].includes(
      event.severity?.toUpperCase()
    )
  ).length

  const mediumEvents = events.filter(
    (event) => event.severity?.toUpperCase() === 'MEDIUM'
  ).length

  const lowEvents = events.filter(
    (event) => event.severity?.toUpperCase() === 'LOW'
  ).length

  const stats = [
    {
      label: 'Total Events',
      value: events.length,
      icon: Activity,
    },
    {
      label: 'High / Critical',
      value: highEvents,
      icon: ShieldAlert,
    },
    {
      label: 'Medium',
      value: mediumEvents,
      icon: AlertTriangle,
    },
    {
      label: 'Low',
      value: lowEvents,
      icon: ShieldCheck,
    },
  ]

  return (
    <div className="page-content">
      <div className="page-heading">
        <div>
          <h2>Security Dashboard</h2>
          <p>Overview of SENTINAL security monitoring.</p>
        </div>

        <button
          className="primary-button"
          onClick={refreshEvents}
          disabled={loading}
        >
          Refresh Events
        </button>
      </div>

      {error && (
        <div className="error-message">
          Backend connection error: {error}
        </div>
      )}

      <div className="stats-grid">
        {stats.map((stat) => {
          const Icon = stat.icon

          return (
            <div className="stat-card" key={stat.label}>
              <div className="stat-icon">
                <Icon size={23} />
              </div>

              <p>{stat.label}</p>

              <h3>
                {loading ? '...' : stat.value}
              </h3>
            </div>
          )
        })}
      </div>

      <section className="content-card">
        <div className="section-heading">
          <div>
            <h3>Recent Security Events</h3>
            <p>Latest records retrieved from FastAPI.</p>
          </div>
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
                  <th>Protocol</th>
                  <th>Severity</th>
                  <th>Threat Score</th>
                </tr>
              </thead>

              <tbody>
                {events.slice(0, 5).map((event) => (
                  <tr key={event.id}>
                    <td>{event.event_type}</td>
                    <td>{event.source_ip || '-'}</td>
                    <td>{event.protocol || '-'}</td>
                    <td>
                      <span className={`severity ${event.severity?.toLowerCase()}`}>
                        {event.severity}
                      </span>
                    </td>
                    <td>{event.threat_score}</td>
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
