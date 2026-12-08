
import { useCallback, useEffect, useRef, useState } from 'react'

import {
  getTraffic,
  getTrafficStats,
  connectTrafficWebSocket,
} from '../services/TrafficService'

const INITIAL_PACKET_LIMIT = 100
const MAX_DISPLAYED_PACKETS = 1000
const RECONNECT_DELAY = 3000
const MAX_RECONNECT_DELAY = 15000

function mergePackets(existingPackets, incomingPackets) {
  const packetMap = new Map()

  for (const packet of existingPackets) {
    packetMap.set(packet.traffic_id, packet)
  }

  for (const packet of incomingPackets) {
    packetMap.set(packet.traffic_id, packet)
  }

  return Array.from(packetMap.values())
    .sort((a, b) => (b.traffic_id ?? 0) - (a.traffic_id ?? 0))
    .slice(0, MAX_DISPLAYED_PACKETS)
}

export default function useTrafficMonitor() {
  const [packets, setPackets] = useState([])

  const [stats, setStats] = useState({
    total_packets_captured: 0,
    buffered_packets: 0,
    buffer_capacity: 2000,
  })

  const [connectionStatus, setConnectionStatus] =
    useState('CONNECTING')

  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [isPaused, setIsPaused] = useState(false)

  const websocketRef = useRef(null)
  const reconnectTimerRef = useRef(null)
  const reconnectAttemptsRef = useRef(0)
  const mountedRef = useRef(false)
  const pausedRef = useRef(false)

  const loadInitialData = useCallback(async () => {
    try {
      setLoading(true)
      setError(null)

      const [trafficData, statsData] = await Promise.all([
        getTraffic(INITIAL_PACKET_LIMIT),
        getTrafficStats(),
      ])

      if (!mountedRef.current) return

      // Merge REST history with packets already received over WebSocket.
      // This prevents the initial request from overwriting live updates.
      setPackets((previousPackets) =>
        mergePackets(previousPackets, trafficData.packets || [])
      )

      setStats(statsData)
    } catch (err) {
      if (!mountedRef.current) return

      setError(err.message || 'Unable to load network traffic.')
    } finally {
      if (mountedRef.current) {
        setLoading(false)
      }
    }
  }, [])

  const refreshStats = useCallback(async () => {
    try {
      const data = await getTrafficStats()

      if (mountedRef.current) {
        setStats(data)
      }
    } catch (err) {
      console.error('Failed to refresh traffic statistics:', err)
    }
  }, [])

  const handleNewPacket = useCallback((packet) => {
    if (pausedRef.current) return

    setPackets((previousPackets) =>
      mergePackets(previousPackets, [packet])
    )

    setStats((previousStats) => ({
      ...previousStats,
      total_packets_captured:
        previousStats.total_packets_captured + 1,
    }))
  }, [])

  useEffect(() => {
    mountedRef.current = true
    let shouldReconnect = true

    const connect = () => {
      if (!mountedRef.current || !shouldReconnect) return

      setConnectionStatus('CONNECTING')

      const websocket = connectTrafficWebSocket({
        onPacket: handleNewPacket,

        onStatusChange: (status) => {
          if (!mountedRef.current) return

          setConnectionStatus(status)

          if (status === 'CONNECTED') {
            reconnectAttemptsRef.current = 0
            clearTimeout(reconnectTimerRef.current)
          }

          if (
            status === 'DISCONNECTED' &&
            shouldReconnect
          ) {
            clearTimeout(reconnectTimerRef.current)

            const delay = Math.min(
              RECONNECT_DELAY * (2 ** reconnectAttemptsRef.current),
              MAX_RECONNECT_DELAY
            )

            reconnectTimerRef.current = setTimeout(() => {
              reconnectAttemptsRef.current += 1
              connect()
            }, delay)
          }
        },

        onError: (err) => {
          console.error('Traffic WebSocket error:', err)
        },
      })

      websocketRef.current = websocket
    }

    loadInitialData()
    connect()

    return () => {
      shouldReconnect = false
      mountedRef.current = false

      clearTimeout(reconnectTimerRef.current)

      if (websocketRef.current) {
        websocketRef.current.close()
        websocketRef.current = null
      }
    }
  }, [handleNewPacket, loadInitialData])

  useEffect(() => {
    const interval = setInterval(() => {
      refreshStats()
    }, 5000)

    return () => clearInterval(interval)
  }, [refreshStats])

  const pauseDisplay = useCallback(() => {
    pausedRef.current = true
    setIsPaused(true)
  }, [])

  const resumeDisplay = useCallback(() => {
    pausedRef.current = false
    setIsPaused(false)
  }, [])

  const clearPackets = useCallback(() => {
    setPackets([])
  }, [])

  return {
    packets,
    stats,
    connectionStatus,
    loading,
    error,
    isPaused,
    pauseDisplay,
    resumeDisplay,
    clearPackets,
    refreshStats,
    reloadTraffic: loadInitialData,
  }
}
