import { useState, useEffect, useCallback, useRef } from 'react'
import { fetchHealth, fetchDatabaseHealth, fetchAiopsStatus, fetchIncidents } from '../api/client'

const REFRESH_INTERVAL_MS = 5000

export function useDashboardData() {
  const [health, setHealth] = useState(null)
  const [dbHealth, setDbHealth] = useState(null)
  const [aiopsStatus, setAiopsStatus] = useState(null)
  const [incidents, setIncidents] = useState(null)

  const [healthError, setHealthError] = useState(null)
  const [dbError, setDbError] = useState(null)
  const [aiopsError, setAiopsError] = useState(null)
  const [incidentsError, setIncidentsError] = useState(null)

  const [loading, setLoading] = useState(true)
  const [lastRefreshed, setLastRefreshed] = useState(null)
  const [refreshPaused, setRefreshPaused] = useState(false)
  const [refreshCount, setRefreshCount] = useState(0)

  const intervalRef = useRef(null)

  const fetchAll = useCallback(async () => {
    // Run all fetches concurrently; isolate failures per endpoint
    const [h, db, aiops, inc] = await Promise.allSettled([
      fetchHealth(),
      fetchDatabaseHealth(),
      fetchAiopsStatus(),
      fetchIncidents(100),
    ])

    if (h.status === 'fulfilled') { setHealth(h.value); setHealthError(null) }
    else { setHealthError(h.reason?.message || 'Unavailable'); setHealth(null) }

    if (db.status === 'fulfilled') { setDbHealth(db.value); setDbError(null) }
    else { setDbError(db.reason?.message || 'Unavailable'); setDbHealth(null) }

    if (aiops.status === 'fulfilled') { setAiopsStatus(aiops.value); setAiopsError(null) }
    else { setAiopsError(aiops.reason?.message || 'Unavailable'); setAiopsStatus(null) }

    if (inc.status === 'fulfilled') { setIncidents(inc.value); setIncidentsError(null) }
    else { setIncidentsError(inc.reason?.message || 'Unavailable'); setIncidents(null) }

    setLoading(false)
    setLastRefreshed(new Date())
    setRefreshCount(c => c + 1)
  }, [])

  // Initial fetch
  useEffect(() => {
    fetchAll()
  }, [fetchAll])

  // Auto-refresh every 5 seconds unless paused
  useEffect(() => {
    if (!refreshPaused) {
      intervalRef.current = setInterval(fetchAll, REFRESH_INTERVAL_MS)
    }
    return () => clearInterval(intervalRef.current)
  }, [fetchAll, refreshPaused])

  const manualRefresh = useCallback(() => {
    setLoading(true)
    fetchAll()
  }, [fetchAll])

  const togglePause = useCallback(() => {
    setRefreshPaused(p => !p)
  }, [])

  return {
    health, dbHealth, aiopsStatus, incidents,
    healthError, dbError, aiopsError, incidentsError,
    loading, lastRefreshed, refreshPaused, refreshCount,
    manualRefresh, togglePause,
  }
}
