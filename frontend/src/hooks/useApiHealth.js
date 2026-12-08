
import { useCallback, useEffect, useState } from 'react'
import { apiGet } from '../services/api'

export default function useApiHealth() {
  const [status, setStatus] = useState('checking')

  const checkHealth = useCallback(async () => {
    try {
      const data = await apiGet('/health')

      if (data?.status !== 'healthy') {
        throw new Error('Backend is not healthy')
      }

      setStatus('connected')
    } catch {
      setStatus('disconnected')
    }
  }, [])

  useEffect(() => {
    checkHealth()

    const intervalId = setInterval(checkHealth, 5000)

    return () => clearInterval(intervalId)
  }, [checkHealth])

  return { status, checkHealth }
}
