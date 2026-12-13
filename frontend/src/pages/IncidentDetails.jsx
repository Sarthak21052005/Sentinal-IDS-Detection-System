
import { useEffect, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import {
  ArrowLeft,
  RefreshCw,
  ShieldAlert,
  Network,
  Activity,
  Server,
  FileText,
  Clock,
  Target,
  ShieldCheck,
} from 'lucide-react'

import { getEventById } from '../services/eventService'
import { formatEventTimestamp } from '../utils/dateUtils'

const DETECTION_INFO = {
  TCP_PORT_SCAN: {
    label: 'TCP Port Scan',
    protocol: 'TCP',
    explanation:
      'The source contacted 12 or more unique destination TCP ports on the same destination within a 10-second window.',
  },
  TCP_HIGH_CONNECTION_RATE: {
    label: 'TCP High Connection Rate',
    protocol: 'TCP',
    explanation:
      'The source generated at least 40 TCP SYN packets within a 10-second window.',
  },
  HTTP_SUSPICIOUS_METHOD: {
    label: 'HTTP Suspicious Method',
    protocol: 'HTTP',
    explanation:
      'A TRACE or TRACK HTTP request method was observed in a plaintext packet payload.',
  },
  HTTP_PATH_TRAVERSAL: {
    label: 'HTTP Path Traversal',
    protocol: 'HTTP',
    explanation:
      'The HTTP request path contained a pattern associated with directory traversal or sensitive file access.',
  },
  FTP_BRUTE_FORCE_SUSPECTED: {
    label: 'FTP Brute Force Suspected',
    protocol: 'FTP',
    explanation:
      'At least five FTP authentication failure responses beginning with 530 were observed within 60 seconds.',
  },
  SMTP_BRUTE_FORCE_SUSPECTED: {
    label: 'SMTP Brute Force Suspected',
    protocol: 'SMTP',
    explanation:
      'At least five SMTP authentication failure responses beginning with 535 or 534 were observed within 60 seconds.',
  },
  ARP_SPOOFING_SUSPECTED: {
    label: 'ARP Spoofing Suspected',
    protocol: 'ARP',
    explanation:
      'An IP address previously associated with one MAC address was observed advertising a different MAC address on the same interface.',
  },
}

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

function getSeverityClass(severity) {
  return (severity || 'INFO').toLowerCase()
}

function getPacketDetails(packetDetails) {
  if (!packetDetails) return null

  try {
    return JSON.stringify(JSON.parse(packetDetails), null, 2)
  } catch {
    return String(packetDetails)
  }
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
      setError(err.message || 'Unable to load incident details.')
      setEvent(null)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    let active = true

    const load = async () => {
      setLoading(true)
      setError('')

      try {
        const data = await getEventById(eventId)
        if (active) setEvent(data)
      } catch (err) {
        if (active) {
          setError(err.message || 'Unable to load incident details.')
          setEvent(null)
        }
      } finally {
        if (active) setLoading(false)
      }
    }

    load()

    return () => {
      active = false
    }
  }, [eventId])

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

        <button className="primary-button" onClick={fetchIncident}>
          <RefreshCw size={16} />
          Retry
        </button>
      </div>
    )
  }

  const score = Math.max(
    0,
    Math.min(100, Number(event.threat_score) || 0)
  )

  const detection = DETECTION_INFO[event.event_type]
  const packetDetails = getPacketDetails(event.packet_details)

  const displayProtocol =
    detection?.protocol || event.protocol || '-'

  return (
    <div className="page-content incident-page">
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
          <p>Security incident investigation and threat assessment.</p>
        </div>

        <button className="secondary-button" onClick={fetchIncident}>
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
              <h3>
                {detection?.label || event.event_type}
              </h3>
              <p>Security Event ID: {event.id}</p>
            </div>
          </div>

          <span className={`severity ${getSeverityClass(event.severity)}`}>
            {event.severity || 'INFO'}
          </span>
        </div>

        <div className="incident-summary-grid">
          <div>
            <span>Threat Score</span>
            <strong>{score}/100</strong>
          </div>

          <div>
            <span>Detection Protocol</span>
            <strong>{displayProtocol}</strong>
          </div>

          <div>
            <span>Detection Method</span>
            <strong>{event.detection_method || '-'}</strong>
          </div>

          <div>
            <span>Timestamp</span>
            <strong>{formatEventTimestamp(event.timestamp)}</strong>
          </div>
        </div>

        <div className="incident-score-section">
          <div className="incident-score-label">
            <span>Threat Assessment Score</span>
            <strong>{score}%</strong>
          </div>

          <div
            className="incident-score-track"
            role="progressbar"
            aria-label="Threat score"
            aria-valuenow={score}
            aria-valuemin={0}
            aria-valuemax={100}
          >
            <div
              className={`incident-score-fill ${getSeverityClass(event.severity)}`}
              style={{ width: `${score}%` }}
            />
          </div>
        </div>
      </section>

      {/* Detection Explanation */}
      <section className="content-card incident-explanation">
        <div className="incident-section-heading">
          <Target size={19} />
          <h3>Why Was This Event Detected?</h3>
        </div>

        <p>
          {event.description || 'No detection description was provided.'}
        </p>

        {detection && (
          <div className="incident-rule-explanation">
            <span>Detection rule explanation</span>
            <p>{detection.explanation}</p>
          </div>
        )}
      </section>

      {/* Network Information */}
      <DetailSection title="Network Information" icon={Network}>
        <DetailField label="Source IP" value={event.source_ip} />
        <DetailField label="Destination IP" value={event.destination_ip} />
        <DetailField label="Source MAC" value={event.source_mac} />
        <DetailField label="Destination MAC" value={event.destination_mac} />
        <DetailField label="Protocol" value={displayProtocol} />
        <DetailField label="Network Interface" value={event.interface} />
        <DetailField label="Source Port" value={event.source_port} />
        <DetailField label="Destination Port" value={event.destination_port} />
        <DetailField
          label="Packet Size"
          value={
            event.packet_size != null
              ? `${event.packet_size} bytes`
              : null
          }
        />
      </DetailSection>

      {/* ARP Information */}
      {(event.arp_operation != null ||
        event.previous_mac ||
        event.observed_mac) && (
        <DetailSection title="ARP Evidence" icon={Server}>
          <DetailField label="ARP Operation" value={event.arp_operation} />
          <DetailField label="Previous MAC" value={event.previous_mac} />
          <DetailField label="Observed MAC" value={event.observed_mac} />
        </DetailSection>
      )}

      {/* Detection Information */}
      <DetailSection title="Detection Information" icon={Activity}>
        <DetailField label="Event Type" value={event.event_type} />
        <DetailField label="Detection Method" value={event.detection_method} />
        <DetailField label="Threat Score" value={`${score}/100`} />
        <DetailField label="Severity" value={event.severity} />
        <DetailField label="Protocol Family" value={displayProtocol} />

        <div className="incident-description">
          <span className="incident-field-label">Backend Description</span>
          <p>{event.description || 'No description available.'}</p>
        </div>
      </DetailSection>

      {/* Threat Scoring Explanation */}
      <section className="content-card incident-scoring-card">
        <div className="incident-section-heading">
          <ShieldCheck size={19} />
          <h3>Threat Scoring Methodology</h3>
        </div>

        <p>
          The detection engine uses a weighted scoring model based on
          behaviour, evidence confidence, frequency and context.
        </p>

        <div className="incident-weight-grid">
          <div><strong>40%</strong><span>Behaviour</span></div>
          <div><strong>30%</strong><span>Evidence</span></div>
          <div><strong>20%</strong><span>Frequency</span></div>
          <div><strong>10%</strong><span>Context</span></div>
        </div>

        <p className="scoring-note">
          The current backend uses a default frequency value of 50 and
          context value of 50. Individual component scores are not stored
          in the event record, so this page displays the final calculated
          score only.
        </p>
      </section>

      {/* Response Information */}
      <DetailSection title="Response Information" icon={ShieldAlert}>
        <DetailField label="Response Action" value={event.response_action} />
        <DetailField label="Response Status" value={event.response_status} />
      </DetailSection>

      {/* Packet Details */}
      <section className="content-card incident-section">
        <div className="incident-section-heading">
          <FileText size={19} />
          <h3>Sanitized Packet Details</h3>
        </div>

        {packetDetails ? (
          <pre className="packet-details">{packetDetails}</pre>
        ) : (
          <p className="muted-text">
            No packet details are available for this event.
          </p>
        )}

        <p className="scoring-note">
          Application payload content is intentionally excluded from
          persisted security event details.
        </p>
      </section>
    </div>
  )
}
