
import { useEffect, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import {
  ArrowLeft,
  RefreshCw,
  ShieldAlert,
  Network,
  Clock,
  Activity,
  Server,
  FileText,
} from 'lucide-react'

import { getEventById } from '../services/eventService'
import { formatEventTimestamp } from '../utils/dateUtils'

function DetailField({ label, value }) {
  return (
    <div className="incident-detail-field">
      <span className="incident-field-label">{label}</span>
      <span className="incident-field-value">
        {value !== null && value !== undefined && value !== ''
          ? String(value)
          : '-'}
      </span>
    </div>
  )
}

function DetailSection({ title, icon: Icon, children }) {
  return (
    <section className="content-card incident-section">
      <div className="incident-section-heading">
        <Icon size={19} />
        <h3>{title}</h3>
      </div>

      <div className="incident-details-grid">
        {children}
      </div>
    </section>
  )
}

export default function IncidentDetails() {
  const { eventId } = useParams()
  const navigate = useNavigate()

  const [event, setEvent] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const fetchIncident = async () => {
    setLoading(true)
    setError('')

    try {
      const data = await getEventById(eventId)
      setEvent(data)
    } catch (err) {
      setError(
        err.message || 'Unable to load incident details.'
      )
      setEvent(null)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    fetchIncident()
  }, [eventId])

  const getPacketDetails = () => {
    if (!event?.packet_details) return null

    try {
      return JSON.stringify(
        JSON.parse(event.packet_details),
        null,
        2
      )
    } catch {
      return event.packet_details
    }
  }

  if (loading) {
    return (
      <div className="page-content">
        <p className="muted-text">Loading incident details...</p>
      </div>
    )
  }

  if (error || !event) {
    return (
      <div className="page-content">
        <div className="page-heading">
          <div>
            <h2>Incident Details</h2>
            <p>Unable to retrieve the selected security event.</p>
          </div>

          <button
            className="secondary-button"
            onClick={() => navigate('/events')}
          >
            <ArrowLeft size={16} />
            Back to Events
          </button>
        </div>

        <div className="error-message">
          {error || 'Security event not found.'}
        </div>

        <button
          className="primary-button"
          onClick={fetchIncident}
        >
          <RefreshCw size={16} />
          Retry
        </button>
      </div>
    )
  }

  return (
    <div className="page-content">
      <div className="page-heading">
        <div>
          <button
            className="back-button"
            onClick={() => navigate('/events')}
          >
            <ArrowLeft size={16} />
            Back to Security Events
          </button>

          <h2>Incident #{event.id}</h2>
          <p>Detailed investigation of the detected security event.</p>
        </div>

        <button
          className="secondary-button"
          onClick={fetchIncident}
        >
          <RefreshCw size={16} />
          Refresh
        </button>
      </div>

      {/* Incident Overview */}
      <section className="content-card incident-overview">
        <div className="incident-overview-top">
          <div className="incident-title">
            <div className="incident-main-icon">
              <ShieldAlert size={25} />
            </div>

            <div>
              <h3>{event.event_type}</h3>
              <p>Security Event ID: {event.id}</p>
            </div>
          </div>

          <span
            className={`severity ${(event.severity || 'INFO').toLowerCase()}`}
          >
            {event.severity || 'INFO'}
          </span>
        </div>

        <div className="incident-summary-grid">
          <div>
            <span>Threat Score</span>
            <strong>{event.threat_score ?? 0}/100</strong>
          </div>

          <div>
            <span>Protocol</span>
            <strong>{event.protocol || '-'}</strong>
          </div>

          <div>
            <span>Detection Method</span>
            <strong>{event.detection_method || '-'}</strong>
          </div>

          <div>
            <span>Timestamp</span>
            <strong>
              {formatEventTimestamp(event.timestamp)}
            </strong>
          </div>
        </div>
      </section>

      {/* Network Information */}
      <DetailSection title="Network Information" icon={Network}>
        <DetailField label="Source IP" value={event.source_ip} />
        <DetailField label="Destination IP" value={event.destination_ip} />
        <DetailField label="Source MAC" value={event.source_mac} />
        <DetailField label="Destination MAC" value={event.destination_mac} />
        <DetailField label="Protocol" value={event.protocol} />
        <DetailField label="Network Interface" value={event.interface} />
        <DetailField label="Source Port" value={event.source_port} />
        <DetailField label="Destination Port" value={event.destination_port} />
        <DetailField label="Packet Size" value={
          event.packet_size != null
            ? `${event.packet_size} bytes`
            : null
        } />
      </DetailSection>

      {/* ARP Information */}
      <DetailSection title="ARP Information" icon={Server}>
        <DetailField label="ARP Operation" value={event.arp_operation} />
        <DetailField label="Previous MAC" value={event.previous_mac} />
        <DetailField label="Observed MAC" value={event.observed_mac} />
      </DetailSection>

      {/* Detection Information */}
      <DetailSection title="Detection Information" icon={Activity}>
        <DetailField label="Event Type" value={event.event_type} />
        <DetailField label="Detection Method" value={event.detection_method} />
        <DetailField label="Threat Score" value={event.threat_score} />
        <DetailField label="Severity" value={event.severity} />

        <div className="incident-description">
          <span className="incident-field-label">Description</span>
          <p>{event.description || 'No description available.'}</p>
        </div>
      </DetailSection>

      {/* Response Information */}
      <DetailSection title="Response Information" icon={ShieldAlert}>
        <DetailField label="Response Action" value={event.response_action} />
        <DetailField label="Response Status" value={event.response_status} />
      </DetailSection>

      {/* Raw Packet Information */}
      <section className="content-card incident-section">
        <div className="incident-section-heading">
          <FileText size={19} />
          <h3>Raw Packet Details</h3>
        </div>

        {getPacketDetails() ? (
          <pre className="packet-details">
            {getPacketDetails()}
          </pre>
        ) : (
          <p className="muted-text">
            No raw packet details are available for this event.
          </p>
        )}
      </section>
    </div>
  )
}
