
import {
  Bell,
  ShieldCheck,
  Wifi,
  WifiOff,
  LoaderCircle,
} from 'lucide-react'

import useApiHealth from '../../hooks/useApiHealth'

export default function Topbar() {
  const { status } = useApiHealth()

  const statusConfig = {
    checking: {
      label: 'Checking API...',
      icon: LoaderCircle,
      className: 'checking',
    },
    connected: {
      label: 'Backend Connected',
      icon: Wifi,
      className: 'connected',
    },
    disconnected: {
      label: 'Backend Disconnected',
      icon: WifiOff,
      className: 'disconnected',
    },
  }

  const currentStatus = statusConfig[status]
  const StatusIcon = currentStatus.icon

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
        <div
          className={`system-indicator ${currentStatus.className}`}
          role="status"
          aria-live="polite"
        >
          <StatusIcon size={15} />
          <span>{currentStatus.label}</span>
        </div>

        <button className="icon-button" aria-label="Notifications">
          <Bell size={19} />
        </button>
      </div>
    </header>
  )
}
