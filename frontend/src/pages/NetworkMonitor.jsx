
import { useMemo, useState } from 'react'
import { Pause, Play, Trash2, RefreshCw } from 'lucide-react'

import useTrafficMonitor from '../hooks/useTrafficMonitor'

import TrafficStats from '../components/network-monitor/TrafficStats'
import TrafficFilters from '../components/network-monitor/TrafficFilters'
import TrafficTable from '../components/network-monitor/TrafficTable'
import PacketDetails from '../components/network-monitor/PacketDetails'

export default function NetworkMonitor() {
  const {
    packets,
    stats,
    connectionStatus,
    loading,
    error,
    isPaused,
    pauseDisplay,
    resumeDisplay,
    clearPackets,
    reloadTraffic,
  } = useTrafficMonitor()

  const [filters, setFilters] = useState({
    protocol: 'ALL',
    ip: '',
    interface: 'ALL',
  })

  const [selectedPacket, setSelectedPacket] = useState(null)

  const handleFilterChange = (field, value) => {
    setFilters((previous) => ({
      ...previous,
      [field]: value,
    }))
  }

  const resetFilters = () => {
    setFilters({
      protocol: 'ALL',
      ip: '',
      interface: 'ALL',
    })
  }

  const filteredPackets = useMemo(() => {
    return packets.filter((packet) => {

const protocolMatches =
  filters.protocol === 'ALL' ||
  packet.protocol === filters.protocol ||
  (filters.protocol === 'IP' && packet.ip_version === 4) ||
  (filters.protocol === 'IPv6' && packet.ip_version === 6)


      const search = filters.ip.trim().toLowerCase()

      const ipMatches =
        !search ||
        packet.src_ip?.toLowerCase().includes(search) ||
        packet.dst_ip?.toLowerCase().includes(search)

      const interfaceMatches =
        filters.interface === 'ALL' ||
        packet.interface === filters.interface

      return (
        protocolMatches &&
        ipMatches &&
        interfaceMatches
      )
    })
  }, [packets, filters])

  const handleClear = () => {
    clearPackets()
    setSelectedPacket(null)
  }

  return (
    <div className="page-content network-monitor-page">
      <div className="page-heading network-monitor-heading">
        <div>
          <h2>Network Monitor</h2>
          <p className="muted-text">
            Live network packet capture and inspection
          </p>
        </div>

        <div className="traffic-toolbar">
          <button
            type="button"
            className="secondary-button"
            onClick={reloadTraffic}
          >
            <RefreshCw size={16} />
            Refresh
          </button>

          <button
            type="button"
            className="secondary-button"
            onClick={isPaused ? resumeDisplay : pauseDisplay}
          >
            {isPaused ? <Play size={16} /> : <Pause size={16} />}
            {isPaused ? 'Resume' : 'Pause'}
          </button>

          <button
            type="button"
            className="secondary-button"
            onClick={handleClear}
          >
            <Trash2 size={16} />
            Clear
          </button>
        </div>
      </div>

      {error && (
        <div className="error-message">
          {error}
        </div>
      )}

      <TrafficStats
        stats={stats}
        connectionStatus={connectionStatus}
      />

      <div className="content-card traffic-content-card">
        <div className="section-heading">
          <div>
            <h3>Live Packet Capture</h3>
            <p className="muted-text">
              {filteredPackets.length.toLocaleString()} packets displayed
              {isPaused ? ' · Display paused' : ' · Live updates enabled'}
            </p>
          </div>

          <span className={`traffic-live-indicator ${
            connectionStatus === 'CONNECTED' && !isPaused
              ? 'active'
              : ''
          }`}>
            <span />
            {isPaused ? 'PAUSED' : connectionStatus}
          </span>
        </div>

        <TrafficFilters
          filters={filters}
          onFilterChange={handleFilterChange}
          onReset={resetFilters}
        />

        <TrafficTable
          packets={filteredPackets}
          selectedPacket={selectedPacket}
          onSelectPacket={setSelectedPacket}
          loading={loading}
        />
      </div>

      <div className="content-card traffic-details-card">
        <PacketDetails
          packet={selectedPacket}
          onClose={() => setSelectedPacket(null)}
        />
      </div>
    </div>
  )
}
