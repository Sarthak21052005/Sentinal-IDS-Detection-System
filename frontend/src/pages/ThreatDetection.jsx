
import {
  ShieldAlert,
  Network,
  Globe,
  Server,
  Mail,
  ShieldCheck,
  Activity,
  Clock,
  LockKeyhole,
} from 'lucide-react'

const RULE_GROUPS = [
  {
    protocol: 'TCP',
    icon: Network,
    description: 'Detects suspicious TCP connection behaviour.',
    rules: [
      {
        id: 'TCP_PORT_SCAN',
        name: 'TCP Port Scan',
        severity: 'HIGH',
        condition: '12 or more unique destination ports contacted within 10 seconds.',
        method: 'Unique destination port counting per source IP and destination IP.',
      },
      {
        id: 'TCP_HIGH_CONNECTION_RATE',
        name: 'TCP High Connection Rate',
        severity: 'HIGH',
        condition: '40 or more TCP SYN packets within 10 seconds.',
        method: 'Time-window SYN packet counting per source IP.',
      },
    ],
  },
  {
    protocol: 'HTTP',
    icon: Globe,
    description: 'Inspects plaintext HTTP request lines for suspicious behaviour.',
    rules: [
      {
        id: 'HTTP_SUSPICIOUS_METHOD',
        name: 'Suspicious HTTP Method',
        severity: 'MEDIUM',
        condition: 'TRACE or TRACK HTTP request method detected.',
        method: 'HTTP request-line inspection.',
      },
      {
        id: 'HTTP_PATH_TRAVERSAL',
        name: 'HTTP Path Traversal',
        severity: 'CRITICAL',
        condition: 'Request path contains suspicious traversal patterns such as ../, %2e%2e, /etc/passwd or boot.ini.',
        method: 'HTTP request-path pattern matching.',
      },
    ],
  },
  {
    protocol: 'FTP',
    icon: Server,
    description: 'Detects repeated FTP authentication failure responses.',
    rules: [
      {
        id: 'FTP_BRUTE_FORCE_SUSPECTED',
        name: 'FTP Brute Force Suspected',
        severity: 'CRITICAL',
        condition: '5 or more FTP server responses beginning with 530 within 60 seconds.',
        method: 'Plaintext FTP control-response inspection.',
      },
    ],
  },
  {
    protocol: 'SMTP',
    icon: Mail,
    description: 'Detects repeated SMTP authentication failure responses.',
    rules: [
      {
        id: 'SMTP_BRUTE_FORCE_SUSPECTED',
        name: 'SMTP Brute Force Suspected',
        severity: 'CRITICAL',
        condition: '5 or more SMTP server responses beginning with 535 or 534 within 60 seconds.',
        method: 'Plaintext SMTP response inspection on ports 25 and 587.',
      },
    ],
  },
  {
    protocol: 'ARP',
    icon: ShieldCheck,
    description: 'Monitors IP-to-MAC address mapping changes.',
    rules: [
      {
        id: 'ARP_SPOOFING_SUSPECTED',
        name: 'ARP Mapping Conflict',
        severity: 'CRITICAL',
        condition: 'A previously observed IP address advertises a different MAC address on the same interface.',
        method: 'ARP reply mapping comparison with a 60-second alert cooldown.',
      },
    ],
  },
]

const SCORING_PROFILES = [
  { name: 'ARP Spoofing', type: 'ARP_SPOOFING_SUSPECTED', behaviour: 85, confidence: 90 },
  { name: 'TCP Port Scan', type: 'TCP_PORT_SCAN', behaviour: 75, confidence: 90 },
  { name: 'TCP High Connection Rate', type: 'TCP_HIGH_CONNECTION_RATE', behaviour: 65, confidence: 85 },
  { name: 'HTTP Suspicious Method', type: 'HTTP_SUSPICIOUS_METHOD', behaviour: 55, confidence: 85 },
  { name: 'HTTP Path Traversal', type: 'HTTP_PATH_TRAVERSAL', behaviour: 85, confidence: 95 },
  { name: 'FTP Brute Force', type: 'FTP_BRUTE_FORCE_SUSPECTED', behaviour: 85, confidence: 90 },
  { name: 'SMTP Brute Force', type: 'SMTP_BRUTE_FORCE_SUSPECTED', behaviour: 85, confidence: 90 },
]

const SEVERITIES = [
  { name: 'CRITICAL', range: '80–100' },
  { name: 'HIGH', range: '60–79.99' },
  { name: 'MEDIUM', range: '40–59.99' },
  { name: 'LOW', range: '20–39.99' },
  { name: 'INFO', range: 'Below 20' },
]

export default function ThreatDetection() {
  return (
    <div className="page-content threat-detection-page">
      <div className="page-heading">
        <div>
          <h2>Threat Detection Engine</h2>
          <p>
            Rule-based network intrusion detection and explainable threat
            classification.
          </p>
        </div>

        <span className="engine-status">
          <span />
          Rule-Based Engine
        </span>
      </div>

      <section className="content-card threat-intro">
        <div className="threat-intro-icon">
          <ShieldAlert size={27} />
        </div>
        <div>
          <h3>Detection Engine Overview</h3>
          <p>
            SENTINAL analyses captured network packets using protocol-specific
            rules, detects suspicious activity, and assigns a threat score
            based on behaviour and evidence confidence.
          </p>
        </div>
      </section>

      <section>
        <div className="threat-section-heading">
          <div>
            <h3>Protocol Detection Coverage</h3>
            <p>Detection rules currently implemented in the backend.</p>
          </div>
        </div>

        <div className="threat-protocol-grid">
          {RULE_GROUPS.map((group) => {
            const Icon = group.icon

            return (
              <div className="content-card threat-protocol-card" key={group.protocol}>
                <div className="threat-protocol-heading">
                  <div className="threat-protocol-icon">
                    <Icon size={22} />
                  </div>
                  <div>
                    <h4>{group.protocol}</h4>
                    <span>{group.rules.length} detection rule(s)</span>
                  </div>
                </div>
                <p>{group.description}</p>
              </div>
            )
          })}
        </div>
      </section>

      <section className="content-card">
        <div className="section-heading">
          <div>
            <h3>Detection Rules</h3>
            <p>Conditions that cause SENTINAL to generate security events.</p>
          </div>
        </div>

        <div className="detection-rule-list">
          {RULE_GROUPS.map((group) => (
            <div className="detection-rule-group" key={group.protocol}>
              <h4>{group.protocol} Rules</h4>

              {group.rules.map((rule) => (
                <article className="detection-rule-card" key={rule.id}>
                  <div className="detection-rule-top">
                    <div>
                      <h5>{rule.name}</h5>
                      <code>{rule.id}</code>
                    </div>

                    <span className={`severity ${rule.severity.toLowerCase()}`}>
                      {rule.severity}
                    </span>
                  </div>

                  <div className="detection-rule-information">
                    <div>
                      <span>Trigger condition</span>
                      <p>{rule.condition}</p>
                    </div>
                    <div>
                      <span>Detection method</span>
                      <p>{rule.method}</p>
                    </div>
                  </div>
                </article>
              ))}
            </div>
          ))}
        </div>
      </section>

      <section className="content-card">
        <div className="section-heading">
          <div>
            <h3>Threat Scoring Model</h3>
            <p>Weighted scoring used by the current DetectionEngine.</p>
          </div>
        </div>

        <div className="scoring-formula">
          <div><strong>40%</strong><span>Behaviour</span></div>
          <div><strong>30%</strong><span>Evidence confidence</span></div>
          <div><strong>20%</strong><span>Frequency</span></div>
          <div><strong>10%</strong><span>Context</span></div>
        </div>

        <div className="scoring-equation">
          Score = (Behaviour × 0.40) + (Evidence × 0.30) +
          (Frequency × 0.20) + (Context × 0.10)
        </div>

        <p className="scoring-note">
          Current implementation uses the rule-specific behaviour profile and
          supplied confidence value. Frequency and context currently default
          to 50 each; they are not yet dynamically calculated.
        </p>

        <div className="scoring-profile-table">
          <h4>Rule Scoring Profiles</h4>
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Detection Rule</th>
                  <th>Behaviour</th>
                  <th>Configured Confidence Reference</th>
                </tr>
              </thead>
              <tbody>
                {SCORING_PROFILES.map((profile) => (
                  <tr key={profile.type}>
                    <td>{profile.name}</td>
                    <td>{profile.behaviour}</td>
                    <td>{profile.confidence}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="scoring-note">
            These are reference values stored in the rule profiles. The current
            scoring function does not automatically use this second profile value;
            it uses the confidence supplied by the detection alert.
          </p>
        </div>
      </section>

      <section className="content-card">
        <div className="section-heading">
          <div>
            <h3>Severity Classification</h3>
            <p>Threat score ranges used to classify security events.</p>
          </div>
        </div>

        <div className="severity-reference-list">
          {SEVERITIES.map((item) => (
            <div className="severity-reference-row" key={item.name}>
              <span className={`severity ${item.name.toLowerCase()}`}>
                {item.name}
              </span>
              <strong>{item.range}</strong>
            </div>
          ))}
        </div>
      </section>

      <section className="content-card detection-limitations">
        <div className="section-heading">
          <div>
            <h3>Inspection Scope and Limitations</h3>
            <p>Important boundaries of the current packet-level engine.</p>
          </div>
        </div>

        <ul>
          <li>
            HTTP inspection operates on individual packet payloads and does
            not perform TCP stream reassembly.
          </li>
          <li>
            HTTPS and other encrypted application payloads cannot be inspected
            by these plaintext application rules.
          </li>
          <li>
            FTP and SMTP authentication detection depends on visible plaintext
            server responses.
          </li>
          <li>
            SMTP implicit TLS on port 465 is not part of the supported
            plaintext response inspection.
          </li>
          <li>
            Detection cooldowns suppress repeated alerts for the same rule
            and source during the cooldown interval.
          </li>
        </ul>
      </section>
    </div>
  )
}
