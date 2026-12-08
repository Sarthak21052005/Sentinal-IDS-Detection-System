
import { apiGet } from './api'

// Fetch all security events
export const getEvents = async () => {
  return await apiGet('/events')
}

// Fetch one security event by its database ID
export const getEventById = async (eventId) => {
  return await apiGet(`/events/${eventId}`)
}
