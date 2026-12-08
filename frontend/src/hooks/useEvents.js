
import { useState, useEffect, useCallback, useRef } from 'react'
import { getEvents } from '../services/eventService'

const REFRESH_INTERVAL = 5000

function useEvents() {
  const [events, setEvents] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  const isFetching = useRef(false)
  const isMounted = useRef(false)

  const refreshEvents = useCallback(async () => {
    // Prevent overlapping API requests.
    if (isFetching.current) return

    isFetching.current = true

    try {
      const data = await getEvents()

      if (isMounted.current) {
        setEvents(data)
        setError(null)
      }
    } catch (err) {
      if (isMounted.current) {
        setError(err.message || 'Failed to fetch security events')
      }
    } finally {
      isFetching.current = false

      if (isMounted.current) {
        setLoading(false)
      }
    }
  }, [])

  useEffect(() => {
    isMounted.current = true

    // Fetch immediately when the component mounts.
    refreshEvents()

    // Automatically fetch events every 5 seconds.
    const intervalId = setInterval(() => {
      refreshEvents()
    }, REFRESH_INTERVAL)

    return () => {
      isMounted.current = false
      clearInterval(intervalId)
    }
  }, [refreshEvents])

  return {
    events,
    loading,
    error,
    refreshEvents,
  }
}

export default useEvents
