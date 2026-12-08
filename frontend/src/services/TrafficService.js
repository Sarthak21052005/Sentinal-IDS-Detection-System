
import { apiGet } from './api'

// Fetch the latest packets from the backend buffer.
export async function getTraffic(limit = 100) {
  return apiGet(`/traffic?limit=${limit}`)
}

// Fetch cumulative capture and buffer statistics.
export async function getTrafficStats() {
  return apiGet('/traffic/stats')
}

// Create a WebSocket connection for live packet updates.
export function connectTrafficWebSocket({
  onPacket,
  onStatusChange,
  onError,
}) {
  const apiBaseUrl =
    import.meta.env.VITE_API_BASE_URL || '/api'

  const websocketBaseUrl = apiBaseUrl.startsWith('http')
    ? apiBaseUrl.replace(/^http/, 'ws').replace(/\/api\/?$/, '')
    : `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}`

  const websocket = new WebSocket(
    `${websocketBaseUrl}/ws/traffic`
  )

  websocket.onopen = () => {
    onStatusChange?.('CONNECTED')
  }

  websocket.onmessage = (message) => {
    try {
      const payload = JSON.parse(message.data)

      if (
        payload.type === 'packet' &&
        payload.data
      ) {
        onPacket?.(payload.data)
      }
    } catch (error) {
      onError?.(error)
    }
  }

  websocket.onerror = (error) => {
    onError?.(error)
  }

  websocket.onclose = () => {
    onStatusChange?.('DISCONNECTED')
  }

  return websocket
}
