
import {
  Activity,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  RefreshCw,
  Radio,
} from 'lucide-react'

import { useState } from 'react'
import { useNavigate } from 'react-router-dom'

import useEvents from '../hooks/useEvents'
import { formatEventTimestamp } from '../utils/dateUtils'

export default function Dashboard() {
  const { events, loading, error, refreshEvents } = useEvents()
  const [refreshing, setRefreshing] = useState(false)
  const navigate = useNavigate()

  const highEvents = events.filter(
    (event) =>
      ['HIGH', 'CRITICAL'].includes(event.severity?.toUpperCase())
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

  return (
    <div className="page-content">
      <div className="page-heading">
        <div>
          <h2>Security Dashboard</h2>
          <p>Overview of SENTINAL security monitoring.</p>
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
            <p>
              Latest security events retrieved from the SENTINAL backend.
            </p>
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
                  <th>Destination IP</th>
                  <th>Protocol</th>
                  <th>Severity</th>
                  <th>Threat Score</th>
                  <th>Timestamp</th>
                </tr>
              </thead>

              <tbody>
                {events.slice(0, 5).map((event) => (
                  <tr
                    key={event.id}
                    onClick={() => openIncident(event.id)}
                    className="clickable-row"
                    title="View incident details"
                  >
                    <td>{event.event_type}</td>

                    <td>{event.source_ip || '-'}</td>

                    <td>{event.destination_ip || '-'}</td>

                    <td>{event.protocol || '-'}</td>

                    <td>
                      <span
                        className={`severity ${event.severity?.toLowerCase()}`}
                      >
                        {event.severity || 'INFO'}
                      </span>
                    </td>

                    <td>{event.threat_score ?? 0}</td>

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
