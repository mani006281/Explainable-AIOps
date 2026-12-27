import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import RefreshBar from '../components/RefreshBar'
import IncidentAnalyticsSection from '../components/IncidentAnalyticsSection'
import IncidentPatternsSection from '../components/IncidentPatternsSection'
import {
  fetchIncidentAnalytics,
  fetchIncidents,
  parseApiError,
} from '../api/client'
import { sanitizePivotEndpoint } from './LogExplorerPage'

const PAGE_SIZE_OPTIONS = Object.freeze([25, 50, 100])
const DEFAULT_PAGE_SIZE = 25
const DEFAULT_MAX_OFFSET = 10000
const DEFAULT_ANALYTICS_ENDPOINT_LIMIT = 10
const MAX_SEARCH_QUERY_LENGTH = 256

const INCIDENT_STATUS_OPTIONS = Object.freeze(['Open', 'Acknowledged', 'Resolved'])
const INCIDENT_SEVERITY_OPTIONS = Object.freeze(['Critical', 'High', 'Medium', 'Low'])

const AUTO_REFRESH_INTERVAL_OPTIONS = Object.freeze([
  { value: 0, label: 'Off' },
  { value: 15, label: '15s' },
  { value: 30, label: '30s' },
  { value: 60, label: '60s' },
])

const INITIAL_FILTERS = Object.freeze({
  status: '',
  severity: '',
  start_time: '',
  end_time: '',
  q: '',
})

const FILTER_LABEL_STYLE = {
  display: 'block',
  fontSize: '0.74rem',
  color: 'var(--color-text-muted)',
  marginBottom: 4,
}

const FILTER_INPUT_STYLE = {
  width: '100%',
  background: 'var(--color-bg-elevated)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-sm)',
  color: 'var(--color-text)',
  padding: '6px 10px',
  fontSize: '0.8rem',
}

function StatusCodeBadge({ code }) {
  if (!code) return <span className="badge badge-muted">&mdash;</span>
  if (code < 300) return <span className="badge badge-success">{code}</span>
  if (code < 400) return <span className="badge badge-info">{code}</span>
  if (code < 500) return <span className="badge badge-warning">{code}</span>
  return <span className="badge badge-danger">{code}</span>
}

function SeverityBadge({ severity }) {
  if (!severity) return <span className="badge badge-muted">&mdash;</span>
  if (severity === 'Critical' || severity === 'High') {
    return <span className="badge badge-danger">{severity}</span>
  }
  if (severity === 'Medium') {
    return <span className="badge badge-warning">{severity}</span>
  }
  if (severity === 'Low') {
    return <span className="badge badge-info">{severity}</span>
  }
  return <span className="badge badge-muted">{severity}</span>
}

function LifecycleStatusBadge({ status }) {
  if (!status) return <span className="badge badge-muted">&mdash;</span>
  if (status === 'Open') return <span className="badge badge-danger">{status}</span>
  if (status === 'Acknowledged') return <span className="badge badge-warning">{status}</span>
  if (status === 'Resolved') return <span className="badge badge-success">{status}</span>
  return <span className="badge badge-muted">{status}</span>
}

function formatTimestamp(ts) {
  try {
    const d = new Date(ts)
    if (Number.isNaN(d.getTime())) return String(ts ?? '\u2014')
    return d.toLocaleString('en-IN', {
      timeZone: 'UTC',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    })
  } catch {
    return String(ts ?? '\u2014')
  }
}

function toUtcIsoString(localValue) {
  const trimmed = String(localValue ?? '').trim()
  if (!trimmed) return ''
  const parsed = new Date(trimmed)
  if (Number.isNaN(parsed.getTime())) return null
  return parsed.toISOString()
}

function validateIncidentFilters(draft) {
  const rawQuery = String(draft.q ?? '')
  if (rawQuery.includes('\0')) {
    return 'Search query must not contain NUL bytes.'
  }
  const trimmedQuery = rawQuery.trim()
  if (trimmedQuery.length > MAX_SEARCH_QUERY_LENGTH) {
    return `Search query must not exceed ${MAX_SEARCH_QUERY_LENGTH} characters.`
  }

  const startIso = toUtcIsoString(draft.start_time)
  const endIso = toUtcIsoString(draft.end_time)
  if (startIso === null || endIso === null) {
    return 'Invalid start or end date/time format.'
  }
  if (startIso && endIso && new Date(startIso) > new Date(endIso)) {
    return 'Start time must be earlier than or equal to end time.'
  }

  return null
}

function areFiltersEqual(a, b) {
  const keys = ['status', 'severity', 'start_time', 'end_time', 'q']
  return keys.every((key) => String(a?.[key] ?? '') === String(b?.[key] ?? ''))
}

function hasAnyActiveFilter(filters) {
  return Boolean(
    filters.status ||
      filters.severity ||
      filters.start_time ||
      filters.end_time ||
      filters.q
  )
}

function buildFilterApiParams(filtersSnapshot) {
  const startIso = toUtcIsoString(filtersSnapshot.start_time)
  const endIso = toUtcIsoString(filtersSnapshot.end_time)
  const cleanedQ = String(filtersSnapshot.q ?? '').trim()

  return {
    status: filtersSnapshot.status || undefined,
    severity: filtersSnapshot.severity || undefined,
    start_time: startIso || undefined,
    end_time: endIso || undefined,
    q: cleanedQ || undefined,
  }
}

export default function IncidentsPage({ onSelectIncident, onPivotToLogs }) {
  const [draftFilters, setDraftFilters] = useState(INITIAL_FILTERS)
  const [appliedFilters, setAppliedFilters] = useState(INITIAL_FILTERS)
  const [pagination, setPagination] = useState({
    limit: DEFAULT_PAGE_SIZE,
    offset: 0,
  })
  const [analyticsGranularity, setAnalyticsGranularity] = useState('auto')
  const [analyticsPath, setAnalyticsPath] = useState('')

  const [incidentsData, setIncidentsData] = useState(null)
  const [incidentsLoading, setIncidentsLoading] = useState(true)
  const [incidentsError, setIncidentsError] = useState(null)

  const [analyticsData, setAnalyticsData] = useState(null)
  const [analyticsLoading, setAnalyticsLoading] = useState(true)
  const [analyticsError, setAnalyticsError] = useState(null)

  const [validationError, setValidationError] = useState(null)
  const [selectedIdx, setSelectedIdx] = useState(null)

  const [autoRefreshSeconds, setAutoRefreshSeconds] = useState(0)
  const [autoRefreshPaused, setAutoRefreshPaused] = useState(false)
  const [lastRefreshed, setLastRefreshed] = useState(null)
  const [refreshCount, setRefreshCount] = useState(0)

  // Request coordination epochs:
  // - combinedEpoch: initial load, Apply/Reset filters, manual or interval refresh
  // - incidentsEpoch: pagination or page-size changes only
  // - analyticsEpoch: granularity or exact endpoint path filter changes only
  const [combinedEpoch, setCombinedEpoch] = useState(0)
  const [incidentsEpoch, setIncidentsEpoch] = useState(0)
  const [analyticsEpoch, setAnalyticsEpoch] = useState(0)

  const mountedRef = useRef(false)
  const incidentsControllerRef = useRef(null)
  const analyticsControllerRef = useRef(null)
  const incidentsGenRef = useRef(0)
  const analyticsGenRef = useRef(0)
  const combinedTriggerKindRef = useRef('manual')

  const appliedFiltersRef = useRef(appliedFilters)
  appliedFiltersRef.current = appliedFilters

  const paginationRef = useRef(pagination)
  paginationRef.current = pagination

  const analyticsGranularityRef = useRef(analyticsGranularity)
  analyticsGranularityRef.current = analyticsGranularity

  const analyticsPathRef = useRef(analyticsPath)
  analyticsPathRef.current = analyticsPath

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      incidentsGenRef.current += 1
      analyticsGenRef.current += 1
      if (incidentsControllerRef.current) {
        incidentsControllerRef.current.abort()
        incidentsControllerRef.current = null
      }
      if (analyticsControllerRef.current) {
        analyticsControllerRef.current.abort()
        analyticsControllerRef.current = null
      }
    }
  }, [])

  const runIncidentsFetch = useCallback(
    async (filtersSnapshot, paginationSnapshot, { force = true } = {}) => {
      if (!mountedRef.current) return { ok: false, skipped: true }

      if (incidentsControllerRef.current) {
        if (!force) {
          return { ok: false, skipped: true }
        }
        incidentsControllerRef.current.abort()
        incidentsControllerRef.current = null
      }

      const controller = new AbortController()
      incidentsControllerRef.current = controller
      const gen = ++incidentsGenRef.current

      setIncidentsLoading(true)
      setIncidentsError(null)

      const baseParams = buildFilterApiParams(filtersSnapshot)
      const params = {
        ...baseParams,
        limit: paginationSnapshot.limit,
        offset: paginationSnapshot.offset,
      }

      try {
        const res = await fetchIncidents(params, { signal: controller.signal })
        if (
          !mountedRef.current ||
          controller.signal.aborted ||
          incidentsGenRef.current !== gen
        ) {
          return { ok: false, aborted: true }
        }
        setIncidentsData(res)
        setIncidentsError(null)
        setSelectedIdx(null)
        return { ok: true }
      } catch (err) {
        if (
          !mountedRef.current ||
          err?.name === 'AbortError' ||
          controller.signal.aborted ||
          incidentsGenRef.current !== gen
        ) {
          return { ok: false, aborted: true }
        }
        const message = err?.status
          ? err.message
          : await parseApiError(err, 'Failed to fetch incidents.')
        if (!mountedRef.current || incidentsGenRef.current !== gen) {
          return { ok: false, aborted: true }
        }
        setIncidentsError(message)
        return { ok: false, error: message }
      } finally {
        if (incidentsControllerRef.current === controller) {
          incidentsControllerRef.current = null
        }
        if (mountedRef.current && incidentsGenRef.current === gen) {
          setIncidentsLoading(false)
        }
      }
    },
    []
  )

  const runAnalyticsFetch = useCallback(
    async (
      filtersSnapshot,
      granularitySnapshot,
      pathSnapshot,
      { force = true } = {}
    ) => {
      if (!mountedRef.current) return { ok: false, skipped: true }

      if (analyticsControllerRef.current) {
        if (!force) {
          return { ok: false, skipped: true }
        }
        analyticsControllerRef.current.abort()
        analyticsControllerRef.current = null
      }

      const controller = new AbortController()
      analyticsControllerRef.current = controller
      const gen = ++analyticsGenRef.current

      setAnalyticsLoading(true)
      setAnalyticsError(null)

      const baseParams = buildFilterApiParams(filtersSnapshot)
      const params = {
        ...baseParams,
        path: pathSnapshot || undefined,
        granularity: granularitySnapshot || 'auto',
        endpoint_limit: DEFAULT_ANALYTICS_ENDPOINT_LIMIT,
      }

      try {
        const res = await fetchIncidentAnalytics(params, { signal: controller.signal })
        if (
          !mountedRef.current ||
          controller.signal.aborted ||
          analyticsGenRef.current !== gen
        ) {
          return { ok: false, aborted: true }
        }
        setAnalyticsData(res)
        setAnalyticsError(null)
        return { ok: true }
      } catch (err) {
        if (
          !mountedRef.current ||
          err?.name === 'AbortError' ||
          controller.signal.aborted ||
          analyticsGenRef.current !== gen
        ) {
          return { ok: false, aborted: true }
        }
        const message = err?.status
          ? err.message
          : await parseApiError(err, 'Failed to fetch incident analytics.')
        if (!mountedRef.current || analyticsGenRef.current !== gen) {
          return { ok: false, aborted: true }
        }
        setAnalyticsError(message)
        return { ok: false, error: message }
      } finally {
        if (analyticsControllerRef.current === controller) {
          analyticsControllerRef.current = null
        }
        if (mountedRef.current && analyticsGenRef.current === gen) {
          setAnalyticsLoading(false)
        }
      }
    },
    []
  )

  const runCombinedFetch = useCallback(
    async ({
      filters,
      pagination: pageState,
      granularity,
      path,
      force = true,
    }) => {
      const [incidentsRes, analyticsRes] = await Promise.allSettled([
        runIncidentsFetch(filters, pageState, { force }),
        runAnalyticsFetch(filters, granularity, path, { force }),
      ])

      if (!mountedRef.current) return

      const anySucceeded = [incidentsRes, analyticsRes].some(
        (res) => res.status === 'fulfilled' && res.value?.ok === true
      )
      if (anySucceeded) {
        setLastRefreshed(new Date())
        setRefreshCount((c) => c + 1)
      }
    },
    [runIncidentsFetch, runAnalyticsFetch]
  )

  // Initial fetch, filter apply/reset, and manual/interval refresh
  useEffect(() => {
    const triggerKind = combinedTriggerKindRef.current
    combinedTriggerKindRef.current = 'manual'
    runCombinedFetch({
      filters: appliedFiltersRef.current,
      pagination: paginationRef.current,
      granularity: analyticsGranularityRef.current,
      path: analyticsPathRef.current,
      force: triggerKind !== 'scheduled',
    })
  }, [combinedEpoch, runCombinedFetch])

  // Pagination-only updates do not re-fetch analytics
  useEffect(() => {
    if (incidentsEpoch === 0) return
    runIncidentsFetch(appliedFiltersRef.current, paginationRef.current, {
      force: true,
    }).then((res) => {
      if (res?.ok && mountedRef.current) {
        setLastRefreshed(new Date())
        setRefreshCount((c) => c + 1)
      }
    })
  }, [incidentsEpoch, runIncidentsFetch])

  // Analytics granularity or endpoint-path updates do not reset or re-fetch incident table pagination
  useEffect(() => {
    if (analyticsEpoch === 0) return
    runAnalyticsFetch(
      appliedFiltersRef.current,
      analyticsGranularityRef.current,
      analyticsPathRef.current,
      { force: true }
    ).then((res) => {
      if (res?.ok && mountedRef.current) {
        setLastRefreshed(new Date())
        setRefreshCount((c) => c + 1)
      }
    })
  }, [analyticsEpoch, runAnalyticsFetch])

  // Optional opt-in auto-refresh via RefreshBar (Off by default to avoid competing with global 5s polling)
  useEffect(() => {
    if (!autoRefreshSeconds || autoRefreshSeconds <= 0 || autoRefreshPaused) {
      return undefined
    }
    const timerId = setInterval(() => {
      if (incidentsControllerRef.current || analyticsControllerRef.current) {
        return
      }
      combinedTriggerKindRef.current = 'scheduled'
      setCombinedEpoch((n) => n + 1)
    }, autoRefreshSeconds * 1000)

    return () => {
      clearInterval(timerId)
    }
  }, [autoRefreshSeconds, autoRefreshPaused])

  const handleDraftChange = (field) => (e) => {
    const value = e.target.value
    setValidationError(null)
    setDraftFilters((prev) => ({
      ...prev,
      [field]: value,
    }))
  }

  const handleApplyFilters = (e) => {
    e.preventDefault()
    const errorMsg = validateIncidentFilters(draftFilters)
    if (errorMsg) {
      setValidationError(errorMsg)
      return
    }

    setValidationError(null)
    const normalized = {
      status: draftFilters.status,
      severity: draftFilters.severity,
      start_time: draftFilters.start_time,
      end_time: draftFilters.end_time,
      q: String(draftFilters.q ?? '').trim(),
    }

    setDraftFilters(normalized)
    setAppliedFilters(normalized)
    setPagination((prev) => ({ ...prev, offset: 0 }))
    combinedTriggerKindRef.current = 'manual'
    setCombinedEpoch((n) => n + 1)
  }

  const handleResetFilters = () => {
    setValidationError(null)
    setDraftFilters(INITIAL_FILTERS)
    setAppliedFilters(INITIAL_FILTERS)
    setAnalyticsPath('')
    setAnalyticsGranularity('auto')
    setPagination((prev) => ({ ...prev, offset: 0 }))
    combinedTriggerKindRef.current = 'manual'
    setCombinedEpoch((n) => n + 1)
  }

  const handlePageSizeChange = (e) => {
    const nextLimit = Number(e.target.value)
    const safeLimit = PAGE_SIZE_OPTIONS.includes(nextLimit)
      ? nextLimit
      : DEFAULT_PAGE_SIZE
    setPagination({ limit: safeLimit, offset: 0 })
    setIncidentsEpoch((n) => n + 1)
  }

  const handlePageChange = (nextOffset) => {
    if (incidentsLoading || nextOffset < 0 || nextOffset > maxOffset) return
    setPagination((prev) => ({ ...prev, offset: nextOffset }))
    setIncidentsEpoch((n) => n + 1)
  }

  const handleGranularityChange = useCallback((nextGranularity) => {
    if (
      nextGranularity !== 'auto' &&
      nextGranularity !== 'hour' &&
      nextGranularity !== 'day'
    ) {
      return
    }
    setAnalyticsGranularity(nextGranularity)
    setAnalyticsEpoch((n) => n + 1)
  }, [])

  const handleEndpointSelect = useCallback((selectedPath) => {
    const cleaned = typeof selectedPath === 'string' ? selectedPath.trim() : ''
    if (!cleaned) return
    setAnalyticsPath((prev) => (prev === cleaned ? '' : cleaned))
    setAnalyticsEpoch((n) => n + 1)
  }, [])

  const handleClearEndpointFilter = () => {
    if (!analyticsPath) return
    setAnalyticsPath('')
    setAnalyticsEpoch((n) => n + 1)
  }

  const handleManualRefresh = () => {
    if (incidentsLoading || analyticsLoading) return
    combinedTriggerKindRef.current = 'manual'
    setCombinedEpoch((n) => n + 1)
  }

  const handleTogglePause = () => {
    setAutoRefreshPaused((prev) => !prev)
  }

  const handleIntervalChange = (nextSeconds) => {
    setAutoRefreshSeconds(nextSeconds)
    if (nextSeconds <= 0) {
      setAutoRefreshPaused(false)
    }
  }

  const handleRowClick = (inc, idx) => {
    setSelectedIdx(idx)
    if (onSelectIncident) onSelectIncident(inc)
  }

  const incidentList = Array.isArray(incidentsData?.incidents)
    ? incidentsData.incidents
    : []
  const totalCount =
    typeof incidentsData?.total_count === 'number'
      ? incidentsData.total_count
      : typeof incidentsData?.incident_count === 'number'
        ? incidentsData.incident_count
        : incidentList.length
  const currentLimit =
    typeof incidentsData?.limit === 'number' && incidentsData.limit > 0
      ? incidentsData.limit
      : pagination.limit
  const currentOffset =
    typeof incidentsData?.offset === 'number' && incidentsData.offset >= 0
      ? incidentsData.offset
      : pagination.offset
  const maxOffset =
    typeof incidentsData?.max_offset === 'number' && incidentsData.max_offset >= 0
      ? incidentsData.max_offset
      : DEFAULT_MAX_OFFSET
  const hasMore = Boolean(incidentsData?.has_more)

  const currentPage = Math.floor(currentOffset / currentLimit) + 1
  const totalPages = totalCount > 0 ? Math.ceil(totalCount / currentLimit) : 1
  const prevOffset = Math.max(0, currentOffset - currentLimit)
  const nextOffset = currentOffset + currentLimit
  const canGoPrev = !incidentsLoading && currentOffset > 0
  const canGoNext = !incidentsLoading && hasMore && nextOffset <= maxOffset
  const offsetCapReached = hasMore && nextOffset > maxOffset

  const rangeStart = incidentList.length > 0 ? currentOffset + 1 : 0
  const rangeEnd = incidentList.length > 0 ? currentOffset + incidentList.length : 0

  const isAnyLoading = incidentsLoading || analyticsLoading
  const pendingDraftChanges = !areFiltersEqual(draftFilters, appliedFilters)
  const filtersActive = hasAnyActiveFilter(appliedFilters)
  const appliedApiFilters = useMemo(
    () => buildFilterApiParams(appliedFilters),
    [appliedFilters]
  )

  return (
    <div className="page-container">
      <div className="page-header">
        <h1>&#128680; Incident History &amp; Analytics</h1>
        <p className="subtitle">
          Server-filtered anomaly incidents and backend-aggregated analytics with bounded in-memory fallback.
        </p>
      </div>

      <RefreshBar
        lastRefreshed={lastRefreshed}
        refreshPaused={autoRefreshPaused}
        refreshCount={refreshCount}
        onRefresh={handleManualRefresh}
        onTogglePause={handleTogglePause}
        loading={isAnyLoading}
        intervalSeconds={autoRefreshSeconds}
        intervalOptions={AUTO_REFRESH_INTERVAL_OPTIONS}
        onIntervalChange={handleIntervalChange}
      />

      {/* Server-Backed Filter Form */}
      <form className="card mb-lg" onSubmit={handleApplyFilters} noValidate>
        <div className="flex-between mb-md" style={{ flexWrap: 'wrap', gap: 'var(--spacing-sm)' }}>
          <div className="flex-center gap-sm" style={{ flexWrap: 'wrap' }}>
            <div
              className="section-title"
              style={{ marginBottom: 0, paddingBottom: 0, borderBottom: 'none' }}
            >
              Incident &amp; Analytics Filters
            </div>
            {pendingDraftChanges && (
              <span
                className="badge badge-warning"
                title="Click Apply Filters to run updated server filters"
              >
                Unapplied draft changes
              </span>
            )}
            {analyticsPath && (
              <span className="badge badge-accent text-mono">
                Analytics path: {analyticsPath}
              </span>
            )}
          </div>

          <div className="flex-center gap-sm" style={{ flexWrap: 'wrap' }}>
            {analyticsPath && (
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={handleClearEndpointFilter}
                disabled={analyticsLoading}
              >
                Clear Endpoint Filter
              </button>
            )}
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={handleResetFilters}
              disabled={isAnyLoading}
            >
              Reset
            </button>
            <button
              type="submit"
              className="btn btn-primary btn-sm"
              disabled={isAnyLoading}
            >
              {isAnyLoading ? 'Applying\u2026' : 'Apply Filters'}
            </button>
          </div>
        </div>

        <div className="grid-4 mb-sm">
          <div>
            <label htmlFor="incident-filter-status" style={FILTER_LABEL_STYLE}>
              Status
            </label>
            <select
              id="incident-filter-status"
              value={draftFilters.status}
              onChange={handleDraftChange('status')}
              style={{ ...FILTER_INPUT_STYLE, cursor: 'pointer' }}
            >
              <option value="">All statuses</option>
              {INCIDENT_STATUS_OPTIONS.map((st) => (
                <option key={st} value={st}>
                  {st}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="incident-filter-severity" style={FILTER_LABEL_STYLE}>
              Severity
            </label>
            <select
              id="incident-filter-severity"
              value={draftFilters.severity}
              onChange={handleDraftChange('severity')}
              style={{ ...FILTER_INPUT_STYLE, cursor: 'pointer' }}
            >
              <option value="">All severities</option>
              {INCIDENT_SEVERITY_OPTIONS.map((sev) => (
                <option key={sev} value={sev}>
                  {sev}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="incident-filter-start" style={FILTER_LABEL_STYLE}>
              Start Time (local &rarr; UTC)
            </label>
            <input
              id="incident-filter-start"
              type="datetime-local"
              step="1"
              value={draftFilters.start_time}
              onChange={handleDraftChange('start_time')}
              style={FILTER_INPUT_STYLE}
            />
          </div>

          <div>
            <label htmlFor="incident-filter-end" style={FILTER_LABEL_STYLE}>
              End Time (local &rarr; UTC)
            </label>
            <input
              id="incident-filter-end"
              type="datetime-local"
              step="1"
              value={draftFilters.end_time}
              onChange={handleDraftChange('end_time')}
              style={FILTER_INPUT_STYLE}
            />
          </div>
        </div>

        <div>
          <label htmlFor="incident-filter-q" style={FILTER_LABEL_STYLE}>
            Search Query (q)
          </label>
          <input
            id="incident-filter-q"
            type="text"
            maxLength={MAX_SEARCH_QUERY_LENGTH}
            placeholder="Search incident ID, path, feature, RCA summary, or response action…"
            value={draftFilters.q}
            onChange={handleDraftChange('q')}
            style={FILTER_INPUT_STYLE}
          />
        </div>

        {validationError && (
          <div className="error-banner mt-md" role="alert" style={{ marginBottom: 0 }}>
            <span>&#9888; {validationError}</span>
          </div>
        )}
      </form>

      {/* Incident Analytics Section */}
      <IncidentAnalyticsSection
        loading={analyticsLoading}
        error={analyticsError}
        data={analyticsData}
        granularity={analyticsGranularity}
        onGranularityChange={handleGranularityChange}
        onEndpointSelect={handleEndpointSelect}
      />

      {/* Active Exact Endpoint Filter Scope Notice */}
      {analyticsPath && (
        <div className="disclaimer-box mb-lg" role="note">
          <div className="flex-between" style={{ flexWrap: 'wrap', gap: 'var(--spacing-sm)' }}>
            <div>
              <strong>Exact endpoint filter active:</strong>{' '}
              <code className="text-mono">{analyticsPath}</code> applies to{' '}
              <strong>Incident Analytics</strong> and{' '}
              <strong>Historical Incident Patterns</strong>. The Incident Log table below is
              not filtered by this exact endpoint path; it uses status, severity, time window,
              and search query (<code>q</code>) because the incidents listing endpoint does not
              filter by exact endpoint path.
            </div>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={handleClearEndpointFilter}
              disabled={analyticsLoading}
            >
              Remove Endpoint Filter
            </button>
          </div>
        </div>
      )}

      {/* Historical Incident Patterns (Opt-In / On-Demand) */}
      <IncidentPatternsSection
        filterParams={appliedApiFilters}
        endpointPath={analyticsPath}
      />

      {/* Disclaimer */}
      <div className="disclaimer-box mb-lg">
        <strong>&#9888; Note:</strong>{' '}
        {incidentsData?.explanation_disclaimer ??
          'Feature contributions represent reconstruction-error contributions from the LSTM Autoencoder, not proven causal root causes.'}
      </div>

      {/* Incident Log Header & Page Size Controls */}
      <div className="flex-between mb-md" style={{ flexWrap: 'wrap', gap: 'var(--spacing-sm)' }}>
        <div className="flex-center gap-sm" style={{ flexWrap: 'wrap' }}>
          <div
            className="section-title"
            style={{ marginBottom: 0, paddingBottom: 0, borderBottom: 'none' }}
          >
            Incident Log
          </div>
          {incidentsData && (
            <span className="badge badge-muted text-mono">
              {incidentList.length > 0
                ? `Showing ${rangeStart}\u2013${rangeEnd} of ${totalCount.toLocaleString('en-US')}`
                : `0 shown (${totalCount.toLocaleString('en-US')} total)`}
            </span>
          )}
          {incidentsData?.storage_mode && (
            <span
              className={`badge ${
                incidentsData.storage_mode === 'memory_fallback'
                  ? 'badge-warning'
                  : 'badge-info'
              }`}
            >
              Storage: {incidentsData.storage_mode}
            </span>
          )}
          {incidentsLoading && incidentsData && (
            <span className="badge badge-info" role="status">
              Refreshing table&hellip;
            </span>
          )}
        </div>

        <label className="flex-center gap-xs" style={{ fontSize: '0.78rem', color: 'var(--color-text-muted)' }}>
          <span>Page size:</span>
          <select
            aria-label="Incidents page size"
            value={pagination.limit}
            onChange={handlePageSizeChange}
            disabled={incidentsLoading}
            style={{
              background: 'var(--color-bg-elevated)',
              border: '1px solid var(--color-border)',
              borderRadius: 'var(--radius-sm)',
              color: 'var(--color-text)',
              padding: '4px 10px',
              fontSize: '0.78rem',
              cursor: 'pointer',
            }}
          >
            {PAGE_SIZE_OPTIONS.map((size) => (
              <option key={size} value={size}>
                {size} per page
              </option>
            ))}
          </select>
        </label>
      </div>

      {incidentsError && (
        <div className="error-banner" role="alert">
          &#9888; Failed to load incidents: {incidentsError}
        </div>
      )}

      {/* Incident Table */}
      {incidentsLoading && !incidentsData ? (
        <div className="card">
          <div className="loading-state" role="status">
            <div className="spinner" />
            <span>Loading incidents&hellip;</span>
          </div>
        </div>
      ) : incidentList.length === 0 ? (
        <div className="card">
          <div className="empty-state">
            <div className="empty-icon" aria-hidden="true">
              {filtersActive || currentOffset > 0 ? '\uD83D\uDD0D' : '\u2705'}
            </div>
            <p>
              {currentOffset > 0
                ? 'No incidents found on this page. Use Previous or Reset filters to view earlier incidents.'
                : filtersActive
                  ? 'No incidents match your active server filters.'
                  : 'No anomaly incidents recorded yet. The detector is monitoring live traffic.'}
            </p>
          </div>
        </div>
      ) : (
        <div className="data-table-wrapper">
          <table className="data-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Timestamp (UTC)</th>
                <th>Endpoint</th>
                <th>Severity</th>
                <th>Lifecycle</th>
                <th>HTTP</th>
                <th>Latency (ms)</th>
                <th>Recon. Error</th>
                <th>Threshold</th>
                <th>Top Feature</th>
                <th>XAI</th>
              </tr>
            </thead>
            <tbody>
              {incidentList.map((inc, i) => {
                const topFeat = inc.top_contributing_features?.[0]
                const rowKey =
                  inc.incident_id ??
                  `${inc.timestamp_utc ?? 'row'}-${inc.path ?? ''}-${currentOffset + i}`
                const cleanEndpoint = sanitizePivotEndpoint(inc?.path)
                const canPivot =
                  typeof onPivotToLogs === 'function' && Boolean(cleanEndpoint)
                return (
                  <tr
                    key={rowKey}
                    className={`row-anomaly${selectedIdx === i ? ' row-selected' : ''}`}
                    onClick={() => handleRowClick(inc, i)}
                    title="Click to view explainability details"
                  >
                    <td style={{ color: 'var(--color-text-dim)', fontSize: '0.75rem' }}>
                      {currentOffset + i + 1}
                    </td>
                    <td
                      className="text-mono"
                      style={{
                        fontSize: '0.76rem',
                        color: 'var(--color-text-muted)',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {formatTimestamp(inc.timestamp_utc)}
                    </td>
                    <td className="text-mono" style={{ color: 'var(--color-info)', fontSize: '0.82rem' }}>
                      {inc.path}
                    </td>
                    <td>
                      <SeverityBadge severity={inc.severity} />
                    </td>
                    <td>
                      <LifecycleStatusBadge status={inc.status} />
                    </td>
                    <td>
                      <StatusCodeBadge code={inc.status_code} />
                    </td>
                    <td className="text-mono" style={{ fontSize: '0.82rem' }}>
                      {inc.response_time_ms?.toFixed(1) ?? '\u2014'}
                    </td>
                    <td className="text-mono" style={{ color: 'var(--color-danger)', fontSize: '0.82rem' }}>
                      {inc.reconstruction_error?.toFixed(6) ?? '\u2014'}
                    </td>
                    <td className="text-mono" style={{ color: 'var(--color-warning)', fontSize: '0.82rem' }}>
                      {inc.threshold?.toFixed(6) ?? '\u2014'}
                    </td>
                    <td style={{ color: 'var(--color-warning)', fontSize: '0.8rem' }}>
                      {topFeat?.feature ?? '\u2014'}
                    </td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <div className="flex-center gap-xs" style={{ whiteSpace: 'nowrap' }}>
                        <button
                          type="button"
                          onClick={() => handleRowClick(inc, i)}
                          aria-label={`View explainability details for ${inc.incident_id || `incident ${currentOffset + i + 1}`}`}
                          style={{
                            background: 'none',
                            border: 'none',
                            padding: '2px 4px',
                            font: 'inherit',
                            fontSize: '0.72rem',
                            color: 'var(--color-primary)',
                            cursor: 'pointer',
                            fontWeight: 600,
                          }}
                        >
                          View &rarr;
                        </button>
                        {canPivot && (
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            onClick={(e) => {
                              e.stopPropagation()
                              onPivotToLogs({
                                endpoint: cleanEndpoint,
                                timestamp_utc: inc.timestamp_utc,
                                window_seconds: 30,
                              })
                            }}
                            title={`Inspect logs for ${cleanEndpoint} (\u00b130s) in Log Explorer`}
                            aria-label={`Inspect logs for ${inc.incident_id || cleanEndpoint} in Log Explorer`}
                            style={{ padding: '2px 7px', fontSize: '0.7rem' }}
                          >
                            Logs &rarr;
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Server Pagination Controls */}
      {incidentsData && (
        <div
          className="flex-between mt-md"
          style={{ flexWrap: 'wrap', gap: 'var(--spacing-sm)', fontSize: '0.8rem' }}
        >
          <div className="text-muted text-mono">
            Page {currentPage} of {totalPages} &middot; Total matching:{' '}
            {totalCount.toLocaleString('en-US')}
            {offsetCapReached && (
              <span className="text-warning" style={{ marginLeft: 8 }}>
                (Max offset {maxOffset.toLocaleString('en-US')} reached; narrow filters for older records)
              </span>
            )}
          </div>

          <div className="flex-center gap-sm">
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => handlePageChange(prevOffset)}
              disabled={!canGoPrev}
            >
              &larr; Previous
            </button>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => handlePageChange(nextOffset)}
              disabled={!canGoNext}
            >
              Next &rarr;
            </button>
          </div>
        </div>
      )}
    </div>
  )
}
