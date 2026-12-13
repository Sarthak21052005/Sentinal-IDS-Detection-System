
import { NavLink } from 'react-router-dom'
import {
  LayoutDashboard,
  Network,
  Activity,
  Settings,
  ShieldCheck,
  ShieldAlert,
} from 'lucide-react'

const navigation = [
  {
    name: 'Dashboard',
    path: '/',
    icon: LayoutDashboard,
  },
  {
    name: 'Security Events',
    path: '/events',
    icon: Activity,
  },
  {
    name: 'Threat Detection',
    path: '/threat-detection',
    icon: ShieldAlert,
  },
  {
    name: 'Network Monitor',
    path: '/network',
    icon: Network,
  },
  {
    name: 'Settings',
    path: '/settings',
    icon: Settings,
  },
]

export default function Sidebar() {
  return (
    <aside className="sidebar">
      <div className="sidebar-brand">
        <div className="brand-icon">
          <ShieldCheck size={25} />
        </div>

        <div>
          <h1>SENTINAL</h1>
          <p>INTRUSION DEFENSE SYSTEM</p>
        </div>
      </div>

      <div className="sidebar-section">
        <p className="sidebar-label">MAIN MENU</p>

        <nav className="sidebar-nav">
          {navigation.map((item) => {
            const Icon = item.icon

            return (
              <NavLink
                key={item.path}
                to={item.path}
                end={item.path === '/'}
                className={({ isActive }) =>
                  `nav-link ${isActive ? 'active' : ''}`
                }
              >
                <Icon size={19} />
                <span>{item.name}</span>
              </NavLink>
            )
          })}
        </nav>
      </div>

      <div className="sidebar-footer">
        <div className="sidebar-version">
          <span className="status-dot" />
          <span>Phase 2 Development</span>
        </div>

        <p>SENTINAL IDS v1.0</p>
      </div>
    </aside>
  )
}
