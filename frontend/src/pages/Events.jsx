
import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import useEvents from '../hooks/useEvents'
import { formatEventTimestamp } from '../utils/dateUtils'

export default function Events() {
  const { events, loading, error, refreshEvents } = useEvents()
  const [severity, setSeverity] = useState('ALL')
  const [search, setSearch] = useState('')
  const navigate = useNavigate()

  const filteredEvents = useMemo(() => {
    return events.filter((event) => {
      const matchesSeverity =
        severity === 'ALL' ||
        event.severity?.toUpperCase() === severity

      const searchText = [
        event.event_type,
        event.source_ip,
        event.destination_ip,
        event.protocol,
      ].join(' ').toLowerCase()

      return (
        matchesSeverity &&
        searchText.includes(search.toLowerCase())
      )
    })
  }, [events, severity, search])

  const openIncident = (eventId) => {
    navigate(`/events/${eventId}`)
  }

  return (
    <div className="page-content">
      <div className="page-heading">
        <div>
          <h2>Security Events</h2>
          <p>Events stored by the SENTINAL detection engine.</p>
        </div>

        <button
          className="primary-button"
          onClick={refreshEvents}
          disabled={loading}
        >
          Refresh
        </button>
      </div>

      <section className="content-card">
        <div className="filters">
          <input
            type="text"
            placeholder="Search IP, protocol or event..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />

          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
            <option value="INFO">Info</option>
          </select>
        </div>

        {error && (
          <div className="error-message">{error}</div>
        )}

        {loading ? (
          <p className="muted-text">Loading events...</p>
        ) : (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Timestamp</th>
                  <th>Event Type</th>
                  <th>Source IP</th>
                  <th>Destination IP</th>
                  <th>Protocol</th>
                  <th>Score</th>
                  <th>Severity</th>
                  <th>Detection Method</th>
                  <th>Response</th>
                </tr>
              </thead>

              <tbody>
                {filteredEvents.map((event) => (
                  <tr
                    key={event.id}
                    onClick={() => openIncident(event.id)}
                    className="clickable-row"
                    title="View incident details"
                  >
                    <td>{event.id}</td>
                    <td>
                      {event.timestamp
                        ? formatEventTimestamp(event.timestamp)
                        : '-'}
                    </td>
                    <td>{event.event_type}</td>
                    <td>{event.source_ip || '-'}</td>
                    <td>{event.destination_ip || '-'}</td>
                    <td>{event.protocol || '-'}</td>
                    <td>{event.threat_score ?? 0}</td>
                    <td>
                      <span
                        className={`severity ${event.severity?.toLowerCase()}`}
                      >
                        {event.severity || 'INFO'}
                      </span>
                    </td>
                    <td>{event.detection_method || '-'}</td>
                    <td>{event.response_status || '-'}</td>
                  </tr>
                ))}

                {filteredEvents.length === 0 && (
                  <tr>
                    <td colSpan="10">
                      No matching events found.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )
}
