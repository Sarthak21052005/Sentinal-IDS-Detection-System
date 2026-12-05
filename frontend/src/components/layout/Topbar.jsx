
import { Bell, ShieldCheck } from 'lucide-react'

export default function Topbar() {
  return (
    <header className="topbar">
      <div>
        <div className="topbar-title">
          <ShieldCheck size={17} />
          <span>Security Operations Center</span>
        </div>

        <p>Intrusion Detection and Defense System</p>
      </div>

      <div className="topbar-actions">
        <div className="system-indicator">
          <span className="status-dot" />
          API integration pending
        </div>

        <button className="icon-button" aria-label="Notifications">
          <Bell size={19} />
        </button>
      </div>
    </header>
  )
}
