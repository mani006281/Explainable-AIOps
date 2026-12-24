import { useState, useEffect, useCallback, useRef } from 'react'
import {
  fetchHealth,
  fetchDatabaseHealth,
  fetchAiopsStatus,
  fetchIncidents,
  fetchPipelineStatus,
  fetchIncidentSummary,
} from '../api/client'

const REFRESH_INTERVAL_MS = 5000

export function useDashboardData() {
  const [health, setHealth] = useState(null)
  const [dbHealth, setDbHealth] = useState(null)
  const [aiopsStatus, setAiopsStatus] = useState(null)
  const [incidents, setIncidents] = useState(null)
  const [pipelineStatus, setPipelineStatus] = useState(null)
  const [incidentSummary, setIncidentSummary] = useState(null)

  const [healthError, setHealthError] = useState(null)
  const [dbError, setDbError] = useState(null)
  const [aiopsError, setAiopsError] = useState(null)
  const [incidentsError, setIncidentsError] = useState(null)
  const [pipelineError, setPipelineError] = useState(null)
  const [incidentSummaryError, setIncidentSummaryError] = useState(null)

  const [loading, setLoading] = useState(true)
  const [lastRefreshed, setLastRefreshed] = useState(null)
  const [refreshPaused, setRefreshPaused] = useState(false)
  const [refreshCount, setRefreshCount] = useState(0)

  const intervalRef = useRef(null)
  const mountedRef = useRef(false)
  const activeControllerRef = useRef(null)
  const activeKindRef = useRef(null)
  const requestGenRef = useRef(0)

  // Track mount lifecycle, abort in-flight polls, and invalidate pending results on unmount
  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      requestGenRef.current += 1
      if (activeControllerRef.current) {
        activeControllerRef.current.abort()
        activeControllerRef.current = null
      }
      activeKindRef.current = null
    }
  }, [])

  const fetchAll = useCallback(async ({ force = false, source = 'scheduled' } = {}) => {
    if (!mountedRef.current) return

    if (activeControllerRef.current) {
      if (!force || activeKindRef.current === 'manual') {
        return
      }
      activeControllerRef.current.abort()
      activeControllerRef.current = null
      activeKindRef.current = null
    }

    const controller = new AbortController()
    activeControllerRef.current = controller
    activeKindRef.current = source
    const gen = ++requestGenRef.current

    try {
      // Run all fetches concurrently; isolate failures per endpoint
      const [h, db, aiops, inc, pipe, incSum] = await Promise.allSettled([
        fetchHealth({ signal: controller.signal }),
        fetchDatabaseHealth({ signal: controller.signal }),
        fetchAiopsStatus({ signal: controller.signal }),
        fetchIncidents(100, { signal: controller.signal }),
        fetchPipelineStatus({ signal: controller.signal }),
        fetchIncidentSummary({}, { signal: controller.signal }),
      ])

      if (
        !mountedRef.current ||
        controller.signal.aborted ||
        requestGenRef.current !== gen
      ) {
        return
      }

      const anySucceeded = [h, db, aiops, inc, pipe, incSum].some(
        (res) => res.status === 'fulfilled'
      )

      if (h.status === 'fulfilled') { setHealth(h.value); setHealthError(null) }
      else { setHealthError(h.reason?.message || 'Unavailable'); setHealth(null) }

      if (db.status === 'fulfilled') { setDbHealth(db.value); setDbError(null) }
      else { setDbError(db.reason?.message || 'Unavailable'); setDbHealth(null) }

      if (aiops.status === 'fulfilled') { setAiopsStatus(aiops.value); setAiopsError(null) }
      else { setAiopsError(aiops.reason?.message || 'Unavailable'); setAiopsStatus(null) }

      if (inc.status === 'fulfilled') { setIncidents(inc.value); setIncidentsError(null) }
      else { setIncidentsError(inc.reason?.message || 'Unavailable'); setIncidents(null) }

      if (pipe.status === 'fulfilled') { setPipelineStatus(pipe.value); setPipelineError(null) }
      else { setPipelineError(pipe.reason?.message || 'Unavailable'); setPipelineStatus(null) }

      if (incSum.status === 'fulfilled') { setIncidentSummary(incSum.value); setIncidentSummaryError(null) }
      else { setIncidentSummaryError(incSum.reason?.message || 'Unavailable'); setIncidentSummary(null) }

      setLoading(false)
      if (anySucceeded) {
        setLastRefreshed(new Date())
        setRefreshCount(c => c + 1)
      }
    } finally {
      if (activeControllerRef.current === controller) {
        activeControllerRef.current = null
        activeKindRef.current = null
      }
    }
  }, [])

  // Initial fetch
  useEffect(() => {
    fetchAll()
  }, [fetchAll])

  // Auto-refresh every 5 seconds unless paused (skips tick if a poll is still active)
  useEffect(() => {
    if (!refreshPaused) {
      intervalRef.current = setInterval(() => {
        fetchAll()
      }, REFRESH_INTERVAL_MS)
    }
    return () => {
      if (intervalRef.current !== null) {
        clearInterval(intervalRef.current)
        intervalRef.current = null
      }
    }
  }, [fetchAll, refreshPaused])

  const manualRefresh = useCallback(() => {
    if (!mountedRef.current) return
    if (activeControllerRef.current && activeKindRef.current === 'manual') {
      return
    }
    setLoading(true)
    fetchAll({ force: true, source: 'manual' })
  }, [fetchAll])

  const togglePause = useCallback(() => {
    setRefreshPaused(p => !p)
  }, [])

  return {
    health, dbHealth, aiopsStatus, incidents, pipelineStatus, incidentSummary,
    healthError, dbError, aiopsError, incidentsError, pipelineError, incidentSummaryError,
    loading, lastRefreshed, refreshPaused, refreshCount,
    manualRefresh, togglePause,
  }
}
