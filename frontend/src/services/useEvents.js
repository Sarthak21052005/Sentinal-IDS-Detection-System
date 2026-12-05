
import { useCallback, useEffect, useState } from 'react'
import { getEvents } from '../services/eventService'

export default function useEvents() {
  const [events, setEvents] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  const fetchEvents = useCallback(async () => {
    try {
      setLoading(true)
      setError(null)

      const data = await getEvents()

      if (!Array.isArray(data)) {
        throw new Error('Invalid events response from server')
      }

      setEvents(data)
    } catch (err) {
      setError(err.message || 'Unable to fetch events')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    fetchEvents()
  }, [fetchEvents])

  return {
    events,
    loading,
    error,
    refreshEvents: fetchEvents,
  }
}
