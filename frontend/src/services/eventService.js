import { apiGet } from './api'

export const getEvents = async () => {
  return await apiGet('/events')
}
