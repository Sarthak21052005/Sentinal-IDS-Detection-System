
import { BrowserRouter, Routes, Route } from 'react-router-dom'

import MainLayout from './components/layout/MainLayout'
import IncidentDetails from './pages/IncidentDetails'
import Dashboard from './pages/Dashboard'
import Events from './pages/Events'
import NetworkMonitor from './pages/NetworkMonitor'
import ThreatDetection from './pages/ThreatDetection'
import Settings from './pages/Settings'

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<MainLayout />}>
          <Route path="/" element={<Dashboard />} />
          <Route path="/events" element={<Events />} />
          <Route path="/events/:eventId" element={<IncidentDetails />} />
          <Route path="/threat-detection" element={<ThreatDetection />} />
          <Route path="/network" element={<NetworkMonitor />} />
          <Route path="/settings" element={<Settings />} />
        </Route>
      </Routes>
    </BrowserRouter>
  )
}
