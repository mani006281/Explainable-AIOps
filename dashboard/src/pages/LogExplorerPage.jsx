import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { fetchLogSummary, fetchLogs, parseApiError } from '../api/client'
import RefreshBar from '../components/RefreshBar'

const DEFAULT_LIMIT = 50
const DEFAULT_MAX_OFFSET = 10000
const DEFAULT_SUMMARY_SERVICE_LIMIT = 20
const DEFAULT_PIVOT_WINDOW_SECONDS = 30
const MAX_PIVOT_WINDOW_SECONDS = 3600
const MAX_ENDPOINT_FILTER_LENGTH = 255

const CANONICAL_SEVERITIES = Object.freeze([
  'DEBUG',
  'INFO',
  'WARNING',
  'ERROR',
  'CRITICAL',
])

const STATUS_CLASS_OPTIONS = Object.freeze([
  { value: '', label: 'All status classes' },
  { value: '2xx', label: '2xx (Success)' },
  { value: '3xx', label: '3xx (Redirect)' },
  { value: '4xx', label: '4xx (Client Error)' },
  { value: '5xx', label: '5xx (Server Error)' },
])

const METHOD_SUGGESTIONS = Object.freeze([
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'HEAD',
  'OPTIONS',
])

const TIME_PRESET_OPTIONS = Object.freeze([
  { value: '', label: 'All time', durationMs: null },
  { value: '15m', label: 'Last 15m', durationMs: 15 * 60 * 1000 },
  { value: '1h', label: 'Last 1h', durationMs: 60 * 60 * 1000 },
  { value: '6h', label: 'Last 6h', durationMs: 6 * 60 * 60 * 1000 },
  { value: '24h', label: 'Last 24h', durationMs: 24 * 60 * 60 * 1000 },
  { value: '7d', label: 'Last 7d', durationMs: 7 * 24 * 60 * 60 * 1000 },
  { value: 'custom', label: 'Custom range', durationMs: null },
])

const AUTO_REFRESH_INTERVAL_OPTIONS = Object.freeze([
  { value: 0, label: 'Off' },
  { value: 15, label: '15s' },
  { value: 30, label: '30s' },
  { value: 60, label: '60s' },
])

const SORT_BY_OPTIONS = Object.freeze([
  { value: 'timestamp_utc', label: 'Event Timestamp' },
  { value: 'ingested_at', label: 'Ingested Time' },
  { value: 'severity', label: 'Severity' },
  { value: 'service', label: 'Service' },
  { value: 'status_code', label: 'HTTP Status' },
  { value: 'response_time_ms', label: 'Latency (ms)' },
])

const SORT_ORDER_OPTIONS = Object.freeze([
  { value: 'desc', label: 'Descending' },
  { value: 'asc', label: 'Ascending' },
])

const PAGE_SIZE_OPTIONS = Object.freeze([25, 50, 100, 200])

const REQUEST_ID_PATTERN = /^[A-Za-z0-9._-]{1,64}$/
const HTTP_METHOD_PATTERN = /^[A-Z][A-Z0-9_-]{0,15}$/

const INITIAL_DRAFT_FILTERS = Object.freeze({
  q: '',
  severities: [],
  service: '',
  endpoint: '',
  request_id: '',
  status_code: '',
  status_class: '',
  error_type: '',
  source: '',
  method: '',
  min_response_time_ms: '',
  timePreset: '',
  start_time: '',
  end_time: '',
})

const INITIAL_APPLIED_QUERY = Object.freeze({
  ...INITIAL_DRAFT_FILTERS,
  sort_by: 'timestamp_utc',
  sort_order: 'desc',
  limit: DEFAULT_LIMIT,
  offset: 0,
  nonce: 0,
})

export function createInitialLogExplorerState() {
  return {
    draftFilters: {
      ...INITIAL_DRAFT_FILTERS,
      severities: [],
    },
    appliedQuery: {
      ...INITIAL_APPLIED_QUERY,
      severities: [],
    },
    autoRefreshSeconds: 0,
    autoRefreshPaused: false,
  }
}

export function isValidTraceRequestId(value) {
  if (typeof value !== 'string') return false
  const cleaned = value.trim()
  return cleaned !== '' && REQUEST_ID_PATTERN.test(cleaned)
}

export function sanitizePivotEndpoint(value) {
  if (typeof value !== 'string') return ''
  const cleaned = value.split('?')[0].split('#')[0].trim()
  if (!cleaned || cleaned.includes('\0')) return ''
  return cleaned.slice(0, MAX_ENDPOINT_FILTER_LENGTH)
}

export function formatLocalDateTimeInput(value) {
  let dateObj = null
  if (value instanceof Date) {
    dateObj = value
  } else if (typeof value === 'string') {
    const trimmed = value.trim()
    if (trimmed) {
      const parsed = new Date(trimmed)
      if (!Number.isNaN(parsed.getTime())) {
        dateObj = parsed
      }
    }
  } else if (typeof value === 'number' && Number.isFinite(value)) {
    const parsed = new Date(value)
    if (!Number.isNaN(parsed.getTime())) {
      dateObj = parsed
    }
  }

  if (!dateObj || Number.isNaN(dateObj.getTime())) {
    return ''
  }

  const year = dateObj.getFullYear()
  if (!Number.isFinite(year) || year < 0 || year > 9999) {
    return ''
  }

  const pad2 = (n) => String(n).padStart(2, '0')
  const yyyy = String(year).padStart(4, '0')
  const mm = pad2(dateObj.getMonth() + 1)
  const dd = pad2(dateObj.getDate())
  const hh = pad2(dateObj.getHours())
  const min = pad2(dateObj.getMinutes())
  const ss = pad2(dateObj.getSeconds())
  return `${yyyy}-${mm}-${dd}T${hh}:${min}:${ss}`
}

function parseAnchorTimestampMs(rawTs) {
  if (rawTs instanceof Date) {
    return rawTs.getTime()
  }
  if (typeof rawTs === 'string') {
    const trimmed = rawTs.trim()
    if (!trimmed) return NaN
    return Date.parse(trimmed)
  }
  if (typeof rawTs === 'number' && Number.isFinite(rawTs)) {
    return rawTs
  }
  return NaN
}

export function createPivotLogExplorerState(pivot, prevState) {
  const safePrev =
    prevState && typeof prevState === 'object' && !Array.isArray(prevState)
      ? prevState
      : createInitialLogExplorerState()
  const rawPivot =
    pivot && typeof pivot === 'object' && !Array.isArray(pivot) ? pivot : {}

  const validRequestId = isValidTraceRequestId(rawPivot.request_id)
    ? rawPivot.request_id.trim()
    : ''
  const validEndpoint = sanitizePivotEndpoint(rawPivot.endpoint ?? rawPivot.path)

  const prevLimit =
    typeof safePrev?.appliedQuery?.limit === 'number' &&
    PAGE_SIZE_OPTIONS.includes(safePrev.appliedQuery.limit)
      ? safePrev.appliedQuery.limit
      : DEFAULT_LIMIT
  const prevNonce =
    typeof safePrev?.appliedQuery?.nonce === 'number' &&
    Number.isFinite(safePrev.appliedQuery.nonce)
      ? safePrev.appliedQuery.nonce
      : 0
  const autoRefreshSeconds =
    typeof safePrev?.autoRefreshSeconds === 'number' &&
    Number.isFinite(safePrev.autoRefreshSeconds)
      ? safePrev.autoRefreshSeconds
      : 0
  const autoRefreshPaused = Boolean(safePrev?.autoRefreshPaused)

  let nextDraftFilters = {
    ...INITIAL_DRAFT_FILTERS,
    severities: [],
  }
  let nextSortOrder = 'desc'

  if (validRequestId) {
    nextDraftFilters = {
      ...INITIAL_DRAFT_FILTERS,
      severities: [],
      request_id: validRequestId,
    }
    nextSortOrder = 'asc'
  } else if (validEndpoint) {
    let timePreset = ''
    let startTime = ''
    let endTime = ''

    const anchorMs = parseAnchorTimestampMs(
      rawPivot.timestamp_utc ?? rawPivot.timestamp
    )
    if (Number.isFinite(anchorMs)) {
      const rawWindow = rawPivot.window_seconds ?? rawPivot.windowSeconds
      const windowSec =
        typeof rawWindow === 'number' &&
        Number.isFinite(rawWindow) &&
        rawWindow > 0
          ? Math.min(rawWindow, MAX_PIVOT_WINDOW_SECONDS)
          : DEFAULT_PIVOT_WINDOW_SECONDS
      const windowMs = windowSec * 1000
      const startDate = new Date(Math.floor((anchorMs - windowMs) / 1000) * 1000)
      const endDate = new Date(Math.ceil((anchorMs + windowMs) / 1000) * 1000)
      const formattedStart = formatLocalDateTimeInput(startDate)
      const formattedEnd = formatLocalDateTimeInput(endDate)
      if (formattedStart && formattedEnd) {
        timePreset = 'custom'
        startTime = formattedStart
        endTime = formattedEnd
      }
    }

    nextDraftFilters = {
      ...INITIAL_DRAFT_FILTERS,
      severities: [],
      endpoint: validEndpoint,
      timePreset,
      start_time: startTime,
      end_time: endTime,
    }
    nextSortOrder = 'asc'
  }

  return {
    draftFilters: nextDraftFilters,
    appliedQuery: {
      ...nextDraftFilters,
      severities: [],
      sort_by: 'timestamp_utc',
      sort_order: nextSortOrder,
      limit: prevLimit,
      offset: 0,
      nonce: prevNonce + 1,
    },
    autoRefreshSeconds,
    autoRefreshPaused,
  }
}

const INPUT_STYLE = {
  background: 'var(--color-bg-elevated)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-sm)',
  color: 'var(--color-text)',
  padding: '6px 10px',
  fontSize: '0.8rem',
  width: '100%',
}

const LABEL_STYLE = {
  display: 'block',
  fontSize: '0.74rem',
  color: 'var(--color-text-muted)',
  marginBottom: 4,
}

function getSeverityBadgeClass(severity) {
  switch (String(severity || '').toUpperCase()) {
    case 'CRITICAL':
    case 'ERROR':
      return 'badge-danger'
    case 'WARNING':
      return 'badge-warning'
    case 'INFO':
      return 'badge-info'
    case 'DEBUG':
    default:
      return 'badge-muted'
  }
}

function getSeverityColorVar(severity) {
  switch (String(severity || '').toUpperCase()) {
    case 'CRITICAL':
    case 'ERROR':
      return 'var(--color-danger)'
    case 'WARNING':
      return 'var(--color-warning)'
    case 'INFO':
      return 'var(--color-info)'
    case 'DEBUG':
    default:
      return 'var(--color-text-muted)'
  }
}

function StatusCodeBadge({ code }) {
  if (code === null || code === undefined) {
    return <span className="badge badge-muted">—</span>
  }
  if (code < 300) return <span className="badge badge-success">{code}</span>
  if (code < 400) return <span className="badge badge-info">{code}</span>
  if (code < 500) return <span className="badge badge-warning">{code}</span>
  return <span className="badge badge-danger">{code}</span>
}

function formatTimestampUtc(ts) {
  if (!ts) return '—'
  try {
    const d = new Date(ts)
    if (Number.isNaN(d.getTime())) return String(ts)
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
    return String(ts)
  }
}

function toUtcIsoString(localValue) {
  const trimmed = String(localValue || '').trim()
  if (!trimmed) return ''
  const parsed = new Date(trimmed)
  if (Number.isNaN(parsed.getTime())) return null
  return parsed.toISOString()
}

function formatContextJson(ctx) {
  if (ctx === null || ctx === undefined) return null
  if (typeof ctx === 'object' && !Array.isArray(ctx) && Object.keys(ctx).length === 0) {
    return null
  }
  try {
    return JSON.stringify(ctx, null, 2)
  } catch {
    return String(ctx)
  }
}

function hasActiveFilters(query) {
  return Boolean(
    query.q ||
      (Array.isArray(query.severities) && query.severities.length > 0) ||
      query.service ||
      query.endpoint ||
      query.request_id ||
      query.status_code ||
      query.status_class ||
      query.error_type ||
      query.source ||
      query.method ||
      query.min_response_time_ms !== '' ||
      query.timePreset
  )
}

function hasTableOnlyFilters(query) {
  return Boolean(
    query.q ||
      query.endpoint ||
      query.request_id ||
      query.status_code ||
      query.status_class ||
      query.error_type ||
      query.source ||
      query.method ||
      query.min_response_time_ms !== ''
  )
}

function areDraftAndAppliedFiltersEqual(draft, applied) {
  const draftSev = Array.isArray(draft.severities) ? draft.severities : []
  const appliedSev = Array.isArray(applied.severities) ? applied.severities : []
  if (draftSev.length !== appliedSev.length) return false
  for (let i = 0; i < draftSev.length; i += 1) {
    if (draftSev[i] !== appliedSev[i]) return false
  }
  const scalarKeys = [
    'q',
    'service',
    'endpoint',
    'request_id',
    'status_code',
    'status_class',
    'error_type',
    'source',
    'method',
    'min_response_time_ms',
    'timePreset',
    'start_time',
    'end_time',
  ]
  return scalarKeys.every((key) => String(draft[key] ?? '') === String(applied[key] ?? ''))
}

function validateDraftFilters(draft) {
  const reqId = String(draft.request_id || '').trim()
  if (reqId && !REQUEST_ID_PATTERN.test(reqId)) {
    return 'Request ID must be 1–64 alphanumeric, ".", "_" or "-" characters.'
  }

  const rawStatus = String(draft.status_code || '').trim()
  if (rawStatus) {
    if (!/^\d+$/.test(rawStatus)) {
      return 'HTTP Status Code must be a whole number between 100 and 599.'
    }
    const parsedStatus = Number(rawStatus)
    if (!Number.isInteger(parsedStatus) || parsedStatus < 100 || parsedStatus > 599) {
      return 'HTTP Status Code must be between 100 and 599.'
    }
  }

  const rawMethod = String(draft.method || '').trim()
  if (rawMethod && !HTTP_METHOD_PATTERN.test(rawMethod.toUpperCase())) {
    return 'HTTP Method must start with a letter and contain 1–16 valid characters (e.g. GET, POST).'
  }

  const rawLatency = String(draft.min_response_time_ms ?? '').trim()
  if (rawLatency) {
    const parsedLatency = Number(rawLatency)
    if (!Number.isFinite(parsedLatency) || parsedLatency < 0) {
      return 'Minimum response time must be a non-negative number in milliseconds.'
    }
  }

  if (draft.timePreset === 'custom') {
    const startIso = toUtcIsoString(draft.start_time)
    const endIso = toUtcIsoString(draft.end_time)
    if (startIso === null || endIso === null) {
      return 'Invalid custom start or end time format.'
    }
    if (startIso && endIso && new Date(startIso) > new Date(endIso)) {
      return 'Start time must be earlier than or equal to end time.'
    }
  }

  return null
}

function resolveTimeWindowIso(query, nowMs = Date.now()) {
  if (!query.timePreset) {
    return { startIso: undefined, endIso: undefined, error: null }
  }

  if (query.timePreset === 'custom') {
    const startIso = toUtcIsoString(query.start_time)
    const endIso = toUtcIsoString(query.end_time)
    if (startIso === null || endIso === null) {
      return { startIso: undefined, endIso: undefined, error: 'Invalid custom start or end time format.' }
    }
    if (startIso && endIso && new Date(startIso) > new Date(endIso)) {
      return {
        startIso: undefined,
        endIso: undefined,
        error: 'Start time must be earlier than or equal to end time.',
      }
    }
    return {
      startIso: startIso || undefined,
      endIso: endIso || undefined,
      error: null,
    }
  }

  const presetMeta = TIME_PRESET_OPTIONS.find((opt) => opt.value === query.timePreset)
  if (!presetMeta || !presetMeta.durationMs) {
    return { startIso: undefined, endIso: undefined, error: null }
  }

  return {
    startIso: new Date(nowMs - presetMeta.durationMs).toISOString(),
    endIso: new Date(nowMs).toISOString(),
    error: null,
  }
}

function formatMetricCount(value) {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value.toLocaleString('en-IN')
  }
  return '—'
}

export default function LogExplorerPage({ persistedState, onPersistedStateChange }) {
  const [localState, setLocalState] = useState(createInitialLogExplorerState)
  const explorerState = persistedState ?? localState

  const updateExplorerState = useCallback(
    (updater) => {
      if (typeof onPersistedStateChange === 'function') {
        onPersistedStateChange(updater)
      } else {
        setLocalState(updater)
      }
    },
    [onPersistedStateChange]
  )

  const {
    draftFilters,
    appliedQuery,
    autoRefreshSeconds = 0,
    autoRefreshPaused = false,
  } = explorerState

  const [logsData, setLogsData] = useState(null)
  const [summaryData, setSummaryData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [logsError, setLogsError] = useState(null)
  const [summaryError, setSummaryError] = useState(null)
  const [validationError, setValidationError] = useState(null)
  const [expandedKey, setExpandedKey] = useState(null)
  const [lastRefreshed, setLastRefreshed] = useState(null)
  const [refreshCount, setRefreshCount] = useState(0)

  const mountedRef = useRef(false)
  const activeControllerRef = useRef(null)
  const activeKindRef = useRef(null)
  const requestGenRef = useRef(0)
  const appliedQueryRef = useRef(appliedQuery)
  appliedQueryRef.current = appliedQuery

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

  const executeFetch = useCallback(
    async (querySnapshot, { force = false, kind = 'manual' } = {}) => {
      if (!mountedRef.current) return

      const { startIso, endIso, error: windowError } = resolveTimeWindowIso(querySnapshot, Date.now())
      if (windowError) {
        setValidationError(windowError)
        setLoading(false)
        return
      }

      if (activeControllerRef.current) {
        if (!force) {
          // Prevent overlapping scheduled auto-refresh requests
          return
        }
        activeControllerRef.current.abort()
        activeControllerRef.current = null
        activeKindRef.current = null
      }

      const controller = new AbortController()
      activeControllerRef.current = controller
      activeKindRef.current = kind
      const gen = ++requestGenRef.current

      setLoading(true)
      setValidationError(null)
      setLogsError(null)
      setSummaryError(null)

      const selectedSevs = Array.isArray(querySnapshot.severities)
        ? querySnapshot.severities
        : []
      const rawStatusCode = String(querySnapshot.status_code || '').trim()
      const rawMinLatency = String(querySnapshot.min_response_time_ms ?? '').trim()
      const cleanedMethod = String(querySnapshot.method || '').trim().toUpperCase()

      const logsParams = {
        q: querySnapshot.q,
        severities: selectedSevs.length > 0 ? selectedSevs : undefined,
        service: querySnapshot.service,
        endpoint: querySnapshot.endpoint,
        request_id: querySnapshot.request_id,
        status_code: rawStatusCode !== '' ? Number(rawStatusCode) : undefined,
        status_class: querySnapshot.status_class,
        error_type: querySnapshot.error_type,
        source: querySnapshot.source,
        method: cleanedMethod || undefined,
        min_response_time_ms: rawMinLatency !== '' ? Number(rawMinLatency) : undefined,
        start_time: startIso,
        end_time: endIso,
        sort_by: querySnapshot.sort_by,
        sort_order: querySnapshot.sort_order,
        limit: querySnapshot.limit,
        offset: querySnapshot.offset,
      }

      // Summary endpoint supports ONLY service, severity/severities, start_time, end_time, service_limit.
      const summaryParams = {
        service: querySnapshot.service,
        severities: selectedSevs.length > 0 ? selectedSevs : undefined,
        start_time: startIso,
        end_time: endIso,
        service_limit: DEFAULT_SUMMARY_SERVICE_LIMIT,
      }

      try {
        const [logsRes, summaryRes] = await Promise.allSettled([
          fetchLogs(logsParams, { signal: controller.signal }),
          fetchLogSummary(summaryParams, { signal: controller.signal }),
        ])

        if (
          !mountedRef.current ||
          controller.signal.aborted ||
          requestGenRef.current !== gen
        ) {
          return
        }

        let anySucceeded = false

        if (logsRes.status === 'fulfilled') {
          setLogsData(logsRes.value)
          setLogsError(null)
          anySucceeded = true
        } else if (logsRes.reason?.name !== 'AbortError') {
          const msg = logsRes.reason?.status
            ? logsRes.reason.message
            : await parseApiError(logsRes.reason, 'Failed to fetch logs.')
          if (!mountedRef.current || requestGenRef.current !== gen) return
          setLogsError(msg)
        }

        if (summaryRes.status === 'fulfilled') {
          setSummaryData(summaryRes.value)
          setSummaryError(null)
          anySucceeded = true
        } else if (summaryRes.reason?.name !== 'AbortError') {
          const msg = summaryRes.reason?.status
            ? summaryRes.reason.message
            : await parseApiError(summaryRes.reason, 'Failed to fetch log summary.')
          if (!mountedRef.current || requestGenRef.current !== gen) return
          setSummaryError(msg)
        }

        if (anySucceeded) {
          setLastRefreshed(new Date())
          setRefreshCount((c) => c + 1)
        }
        setLoading(false)
      } finally {
        if (activeControllerRef.current === controller) {
          activeControllerRef.current = null
          activeKindRef.current = null
        }
      }
    },
    []
  )

  useEffect(() => {
    executeFetch(appliedQuery, { force: true, kind: 'manual' })
  }, [appliedQuery, executeFetch])

  useEffect(() => {
    if (!autoRefreshSeconds || autoRefreshSeconds <= 0 || autoRefreshPaused) {
      return undefined
    }
    const timerId = setInterval(() => {
      executeFetch(appliedQueryRef.current, { force: false, kind: 'scheduled' })
    }, autoRefreshSeconds * 1000)

    return () => {
      clearInterval(timerId)
    }
  }, [autoRefreshSeconds, autoRefreshPaused, executeFetch])

  const handleDraftChange = (field) => (e) => {
    const value = e.target.value
    setValidationError(null)
    updateExplorerState((prev) => ({
      ...prev,
      draftFilters: {
        ...prev.draftFilters,
        [field]: value,
      },
    }))
  }

  const handleToggleSeverity = (severity) => {
    setValidationError(null)
    updateExplorerState((prev) => {
      const current = Array.isArray(prev.draftFilters.severities)
        ? prev.draftFilters.severities
        : []
      const exists = current.includes(severity)
      const nextRaw = exists
        ? current.filter((item) => item !== severity)
        : [...current, severity]
      const ordered = CANONICAL_SEVERITIES.filter((sev) => nextRaw.includes(sev))
      return {
        ...prev,
        draftFilters: {
          ...prev.draftFilters,
          severities: ordered,
        },
      }
    })
  }

  const handleClearSeverities = () => {
    setValidationError(null)
    updateExplorerState((prev) => ({
      ...prev,
      draftFilters: {
        ...prev.draftFilters,
        severities: [],
      },
    }))
  }

  const handleTimePresetSelect = (presetValue) => {
    setValidationError(null)
    updateExplorerState((prev) => ({
      ...prev,
      draftFilters: {
        ...prev.draftFilters,
        timePreset: presetValue,
        start_time: presetValue === 'custom' ? prev.draftFilters.start_time : '',
        end_time: presetValue === 'custom' ? prev.draftFilters.end_time : '',
      },
    }))
  }

  const applyQuickFilterToDraft = (field, rawValue) => {
    const cleaned = String(rawValue || '').trim()
    if (!cleaned) return
    setValidationError(null)
    updateExplorerState((prev) => ({
      ...prev,
      draftFilters: {
        ...prev.draftFilters,
        [field]: cleaned,
      },
    }))
  }

  const handleSortByChange = (e) => {
    const nextSortBy = e.target.value
    setExpandedKey(null)
    updateExplorerState((prev) => ({
      ...prev,
      appliedQuery: {
        ...prev.appliedQuery,
        sort_by: nextSortBy,
        offset: 0,
        nonce: prev.appliedQuery.nonce + 1,
      },
    }))
  }

  const handleSortOrderChange = (e) => {
    const nextSortOrder = e.target.value
    setExpandedKey(null)
    updateExplorerState((prev) => ({
      ...prev,
      appliedQuery: {
        ...prev.appliedQuery,
        sort_order: nextSortOrder,
        offset: 0,
        nonce: prev.appliedQuery.nonce + 1,
      },
    }))
  }

  const handlePageSizeChange = (e) => {
    const nextLimit = Number(e.target.value) || DEFAULT_LIMIT
    setExpandedKey(null)
    updateExplorerState((prev) => ({
      ...prev,
      appliedQuery: {
        ...prev.appliedQuery,
        limit: nextLimit,
        offset: 0,
        nonce: prev.appliedQuery.nonce + 1,
      },
    }))
  }

  const handleApplyFilters = (e) => {
    e.preventDefault()
    const errorMessage = validateDraftFilters(draftFilters)
    if (errorMessage) {
      setValidationError(errorMessage)
      return
    }

    setValidationError(null)
    setExpandedKey(null)

    const normalizedDraft = {
      ...draftFilters,
      q: String(draftFilters.q || '').trim(),
      severities: CANONICAL_SEVERITIES.filter((sev) =>
        (Array.isArray(draftFilters.severities) ? draftFilters.severities : []).includes(sev)
      ),
      service: String(draftFilters.service || '').trim(),
      endpoint: String(draftFilters.endpoint || '').trim(),
      request_id: String(draftFilters.request_id || '').trim(),
      status_code: String(draftFilters.status_code || '').trim(),
      status_class: String(draftFilters.status_class || '').trim(),
      error_type: String(draftFilters.error_type || '').trim(),
      source: String(draftFilters.source || '').trim(),
      method: String(draftFilters.method || '').trim().toUpperCase(),
      min_response_time_ms: String(draftFilters.min_response_time_ms ?? '').trim(),
      timePreset: draftFilters.timePreset || '',
      start_time: draftFilters.timePreset === 'custom' ? String(draftFilters.start_time || '') : '',
      end_time: draftFilters.timePreset === 'custom' ? String(draftFilters.end_time || '') : '',
    }

    updateExplorerState((prev) => ({
      ...prev,
      draftFilters: normalizedDraft,
      appliedQuery: {
        ...prev.appliedQuery,
        ...normalizedDraft,
        offset: 0,
        nonce: prev.appliedQuery.nonce + 1,
      },
    }))
  }

  const handleReset = () => {
    setValidationError(null)
    setLogsError(null)
    setSummaryError(null)
    setExpandedKey(null)
    updateExplorerState((prev) => ({
      ...prev,
      draftFilters: {
        ...INITIAL_DRAFT_FILTERS,
        severities: [],
      },
      appliedQuery: {
        ...INITIAL_APPLIED_QUERY,
        severities: [],
        nonce: prev.appliedQuery.nonce + 1,
      },
    }))
  }

  const handleManualRefresh = () => {
    if (activeControllerRef.current && activeKindRef.current === 'manual') {
      return
    }
    setExpandedKey(null)
    executeFetch(appliedQueryRef.current, { force: true, kind: 'manual' })
  }

  const handleToggleAutoRefreshPause = () => {
    updateExplorerState((prev) => ({
      ...prev,
      autoRefreshPaused: !prev.autoRefreshPaused,
    }))
  }

  const handleIntervalChange = (nextSeconds) => {
    updateExplorerState((prev) => ({
      ...prev,
      autoRefreshSeconds: nextSeconds,
      autoRefreshPaused: nextSeconds <= 0 ? false : prev.autoRefreshPaused,
    }))
  }

  const serviceSuggestions = useMemo(() => {
    const names = new Set()
    if (Array.isArray(summaryData?.services)) {
      for (const entry of summaryData.services) {
        if (entry?.service) names.add(entry.service)
      }
    }
    if (draftFilters.service) names.add(draftFilters.service)
    if (appliedQuery.service) names.add(appliedQuery.service)
    return Array.from(names)
  }, [summaryData, draftFilters.service, appliedQuery.service])

  const logs = Array.isArray(logsData?.logs) ? logsData.logs : []
  const totalCount = typeof logsData?.total_count === 'number' ? logsData.total_count : logs.length
  const currentLimit =
    typeof logsData?.limit === 'number' && logsData.limit > 0 ? logsData.limit : appliedQuery.limit
  const currentOffset =
    typeof logsData?.offset === 'number' && logsData.offset >= 0 ? logsData.offset : appliedQuery.offset
  const maxOffset =
    typeof logsData?.max_offset === 'number' && logsData.max_offset >= 0
      ? logsData.max_offset
      : DEFAULT_MAX_OFFSET
  const hasMore = Boolean(logsData?.has_more)
  const currentPage = Math.floor(currentOffset / currentLimit) + 1
  const totalPages = totalCount > 0 ? Math.ceil(totalCount / currentLimit) : 1
  const prevOffset = Math.max(0, currentOffset - currentLimit)
  const nextOffset = currentOffset + currentLimit
  const canGoPrev = !loading && currentOffset > 0
  const canGoNext = !loading && hasMore && nextOffset <= maxOffset
  const offsetCapReached = hasMore && nextOffset > maxOffset

  const handlePageChange = (targetOffset) => {
    if (loading || targetOffset < 0 || targetOffset > maxOffset) return
    setExpandedKey(null)
    updateExplorerState((prev) => ({
      ...prev,
      appliedQuery: {
        ...prev.appliedQuery,
        offset: targetOffset,
        nonce: prev.appliedQuery.nonce + 1,
      },
    }))
  }

  const toggleExpand = (rowKey) => {
    setExpandedKey((prev) => (prev === rowKey ? null : rowKey))
  }

  const storageMode = logsData?.storage_mode || summaryData?.storage_mode || null
  const isMemoryFallback = storageMode === 'memory_fallback'
  const filtersActive = hasActiveFilters(appliedQuery)
  const tableOnlyFiltersActive = hasTableOnlyFilters(appliedQuery)
  const pendingDraftChanges = !areDraftAndAppliedFiltersEqual(draftFilters, appliedQuery)
  const draftSeverities = Array.isArray(draftFilters.severities) ? draftFilters.severities : []
  const topServices = Array.isArray(summaryData?.services) ? summaryData.services : []

  return (
    <div className="page-container">
      {/* Page Header */}
      <div className="page-header">
        <h1>📜 Log Explorer</h1>
        <p className="subtitle">
          Monitor aggregated log health, filter across services and HTTP attributes, and inspect ingested observability traces.
        </p>
      </div>

      {/* Auto-Refresh & Manual Refresh Bar */}
      <RefreshBar
        lastRefreshed={lastRefreshed}
        refreshPaused={autoRefreshPaused}
        refreshCount={refreshCount}
        onRefresh={handleManualRefresh}
        onTogglePause={handleToggleAutoRefreshPause}
        loading={loading}
        intervalSeconds={autoRefreshSeconds}
        intervalOptions={AUTO_REFRESH_INTERVAL_OPTIONS}
        onIntervalChange={handleIntervalChange}
      />

      {/* Summary KPI Section */}
      <section className="card mb-lg" aria-label="Log Summary Metrics">
        <div className="flex-between mb-md" style={{ flexWrap: 'wrap', gap: 'var(--spacing-sm)' }}>
          <div className="section-title" style={{ marginBottom: 0, paddingBottom: 0, borderBottom: 'none' }}>
            Log Summary
          </div>
          <div className="flex-center gap-sm" style={{ flexWrap: 'wrap', fontSize: '0.75rem' }}>
            <span className="badge badge-warning">
              HTTP 4xx: {formatMetricCount(summaryData?.http_4xx_count)}
            </span>
            <span className="badge badge-danger">
              HTTP 5xx: {formatMetricCount(summaryData?.http_5xx_count)}
            </span>
            <span className="badge badge-muted">
              Services: {formatMetricCount(summaryData?.distinct_services)}
            </span>
            {storageMode && (
              <span
                className={`badge ${isMemoryFallback ? 'badge-warning' : 'badge-info'}`}
                title="Active log storage backend"
              >
                Storage: {storageMode}
              </span>
            )}
          </div>
        </div>

        <div className="grid-6">
          <div
            style={{
              background: 'var(--color-bg-elevated)',
              border: '1px solid var(--color-border-soft)',
              borderRadius: 'var(--radius-sm)',
              padding: 'var(--spacing-md)',
            }}
          >
            <div className="card-title">Total Logs</div>
            <div className="metric-value mt-sm" style={{ fontSize: '1.55rem', color: 'var(--color-text)' }}>
              {formatMetricCount(summaryData?.total_logs)}
            </div>
            <div className="metric-label">matching summary scope</div>
          </div>

          {CANONICAL_SEVERITIES.map((sev) => (
            <div
              key={sev}
              style={{
                background: 'var(--color-bg-elevated)',
                border: '1px solid var(--color-border-soft)',
                borderRadius: 'var(--radius-sm)',
                padding: 'var(--spacing-md)',
              }}
            >
              <div className="card-title">{sev}</div>
              <div
                className="metric-value mt-sm"
                style={{ fontSize: '1.55rem', color: getSeverityColorVar(sev) }}
              >
                {formatMetricCount(summaryData?.severity_counts?.[sev])}
              </div>
              <div className="metric-label">severity count</div>
            </div>
          ))}
        </div>

        {tableOnlyFiltersActive && (
          <div
            className="disclaimer-box mt-md"
            role="note"
          >
            <strong>Summary scope:</strong> Summary KPI cards and service counts reflect{' '}
            <em>Service</em>, <em>Severity</em>, and <em>Time Range</em> only. Table-only filters
            (keyword, endpoint, request ID, HTTP status, error type, source, method, or latency) narrow
            the log table below without altering summary metrics.
          </div>
        )}

        {summaryError && (
          <div className="error-banner mt-md" style={{ marginBottom: 0 }}>
            <span>⚠ Summary unavailable: {summaryError}</span>
          </div>
        )}

        {topServices.length > 0 && (
          <div className="mt-md" style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 'var(--spacing-xs)' }}>
            <span className="text-dim" style={{ fontSize: '0.74rem', marginRight: 4 }}>
              Top Services (click to stage filter):
            </span>
            {topServices.slice(0, 8).map((svc) => {
              const isDraftSelected = draftFilters.service === svc.service
              return (
                <button
                  key={svc.service}
                  type="button"
                  className={`filter-chip${isDraftSelected ? ' active' : ''}`}
                  onClick={() => applyQuickFilterToDraft('service', svc.service)}
                  title={`Stage service filter "${svc.service}" (${svc.count} logs, ${svc.error_count} errors)`}
                >
                  <span className="text-mono">{svc.service}</span>
                  <span className="text-dim">({svc.count})</span>
                </button>
              )
            })}
          </div>
        )}
      </section>

      {/* Filter & Query Form */}
      <form className="card mb-lg" onSubmit={handleApplyFilters} noValidate>
        <div className="flex-between mb-md" style={{ flexWrap: 'wrap', gap: 'var(--spacing-sm)' }}>
          <div className="flex-center gap-sm" style={{ flexWrap: 'wrap' }}>
            <div className="section-title" style={{ marginBottom: 0, paddingBottom: 0, borderBottom: 'none' }}>
              Search &amp; Filters
            </div>
            {pendingDraftChanges && (
              <span className="badge badge-warning" title="Click Apply Filters to run updated draft filters">
                Unapplied draft changes
              </span>
            )}
          </div>
          <div className="flex-center gap-sm" style={{ flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={handleReset}
              disabled={loading}
            >
              Reset
            </button>
            <button
              type="submit"
              className="btn btn-primary btn-sm"
              disabled={loading}
            >
              {loading ? 'Applying…' : 'Apply Filters'}
            </button>
          </div>
        </div>

        {/* Multi-Severity Selection */}
        <div className="mb-md">
          <span style={LABEL_STYLE}>Severities (multi-select)</span>
          <div className="flex-center gap-xs" style={{ flexWrap: 'wrap' }}>
            <button
              type="button"
              className={`filter-chip${draftSeverities.length === 0 ? ' active' : ''}`}
              aria-pressed={draftSeverities.length === 0}
              onClick={handleClearSeverities}
            >
              All Severities
            </button>
            {CANONICAL_SEVERITIES.map((sev) => {
              const selected = draftSeverities.includes(sev)
              return (
                <button
                  key={sev}
                  type="button"
                  className={`filter-chip${selected ? ' active' : ''}`}
                  aria-pressed={selected}
                  onClick={() => handleToggleSeverity(sev)}
                >
                  <span
                    style={{
                      width: 7,
                      height: 7,
                      borderRadius: '50%',
                      background: getSeverityColorVar(sev),
                      display: 'inline-block',
                    }}
                  />
                  {sev}
                </button>
              )
            })}
          </div>
        </div>

        {/* Time Range Presets */}
        <div className="mb-md">
          <span style={LABEL_STYLE}>Time Range Preset</span>
          <div className="flex-center gap-xs" style={{ flexWrap: 'wrap' }}>
            {TIME_PRESET_OPTIONS.map((preset) => {
              const active = (draftFilters.timePreset || '') === preset.value
              return (
                <button
                  key={preset.value || 'all-time'}
                  type="button"
                  className={`filter-chip${active ? ' active' : ''}`}
                  aria-pressed={active}
                  onClick={() => handleTimePresetSelect(preset.value)}
                >
                  {preset.label}
                </button>
              )
            })}
          </div>
        </div>

        {/* Row 1: Keyword, Service, Endpoint, Request ID */}
        <div className="grid-4 mb-md">
          <div>
            <label htmlFor="log-filter-q" style={LABEL_STYLE}>
              Keyword (Message)
            </label>
            <input
              id="log-filter-q"
              type="text"
              maxLength={256}
              placeholder="e.g. timeout, connection..."
              value={draftFilters.q}
              onChange={handleDraftChange('q')}
              style={INPUT_STYLE}
            />
          </div>

          <div>
            <label htmlFor="log-filter-service" style={LABEL_STYLE}>
              Service
            </label>
            <input
              id="log-filter-service"
              type="text"
              list="log-service-suggestions"
              maxLength={64}
              placeholder="e.g. orders-service"
              value={draftFilters.service}
              onChange={handleDraftChange('service')}
              style={INPUT_STYLE}
            />
            <datalist id="log-service-suggestions">
              {serviceSuggestions.map((svcName) => (
                <option key={svcName} value={svcName} />
              ))}
            </datalist>
          </div>

          <div>
            <label htmlFor="log-filter-endpoint" style={LABEL_STYLE}>
              Endpoint
            </label>
            <input
              id="log-filter-endpoint"
              type="text"
              maxLength={255}
              placeholder="e.g. /orders/"
              value={draftFilters.endpoint}
              onChange={handleDraftChange('endpoint')}
              style={INPUT_STYLE}
            />
          </div>

          <div>
            <label htmlFor="log-filter-request-id" style={LABEL_STYLE}>
              Request ID
            </label>
            <input
              id="log-filter-request-id"
              type="text"
              maxLength={64}
              placeholder="e.g. req-abc123"
              value={draftFilters.request_id}
              onChange={handleDraftChange('request_id')}
              style={INPUT_STYLE}
            />
          </div>
        </div>

        {/* Row 2: HTTP Status Code, Status Class, Method, Min Latency */}
        <div className="grid-4 mb-md">
          <div>
            <label htmlFor="log-filter-status-code" style={LABEL_STYLE}>
              HTTP Status Code
            </label>
            <input
              id="log-filter-status-code"
              type="number"
              min={100}
              max={599}
              step={1}
              placeholder="100–599 (e.g. 504)"
              value={draftFilters.status_code}
              onChange={handleDraftChange('status_code')}
              style={INPUT_STYLE}
            />
          </div>

          <div>
            <label htmlFor="log-filter-status-class" style={LABEL_STYLE}>
              HTTP Status Class
            </label>
            <select
              id="log-filter-status-class"
              value={draftFilters.status_class}
              onChange={handleDraftChange('status_class')}
              style={{ ...INPUT_STYLE, cursor: 'pointer' }}
            >
              {STATUS_CLASS_OPTIONS.map((opt) => (
                <option key={opt.value || 'all-status-class'} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="log-filter-method" style={LABEL_STYLE}>
              HTTP Method
            </label>
            <input
              id="log-filter-method"
              type="text"
              list="log-method-suggestions"
              maxLength={16}
              placeholder="e.g. GET, POST"
              value={draftFilters.method}
              onChange={handleDraftChange('method')}
              style={INPUT_STYLE}
            />
            <datalist id="log-method-suggestions">
              {METHOD_SUGGESTIONS.map((m) => (
                <option key={m} value={m} />
              ))}
            </datalist>
          </div>

          <div>
            <label htmlFor="log-filter-min-latency" style={LABEL_STYLE}>
              Min Latency (ms)
            </label>
            <input
              id="log-filter-min-latency"
              type="number"
              min={0}
              step="any"
              placeholder="e.g. 500"
              value={draftFilters.min_response_time_ms}
              onChange={handleDraftChange('min_response_time_ms')}
              style={INPUT_STYLE}
            />
          </div>
        </div>

        {/* Row 3: Error Type, Source, Sort & Page Size */}
        <div className="grid-4 mb-md">
          <div>
            <label htmlFor="log-filter-error-type" style={LABEL_STYLE}>
              Error Type
            </label>
            <input
              id="log-filter-error-type"
              type="text"
              maxLength={128}
              placeholder="e.g. TimeoutError"
              value={draftFilters.error_type}
              onChange={handleDraftChange('error_type')}
              style={INPUT_STYLE}
            />
          </div>

          <div>
            <label htmlFor="log-filter-source" style={LABEL_STYLE}>
              Source
            </label>
            <input
              id="log-filter-source"
              type="text"
              maxLength={32}
              placeholder="e.g. cloud_api"
              value={draftFilters.source}
              onChange={handleDraftChange('source')}
              style={INPUT_STYLE}
            />
          </div>

          <div>
            <label htmlFor="log-sort-by" style={LABEL_STYLE}>
              Sort By (applies immediately)
            </label>
            <select
              id="log-sort-by"
              value={appliedQuery.sort_by}
              onChange={handleSortByChange}
              style={{ ...INPUT_STYLE, cursor: 'pointer' }}
            >
              {SORT_BY_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div className="grid-2" style={{ gap: 'var(--spacing-sm)' }}>
            <div>
              <label htmlFor="log-sort-order" style={LABEL_STYLE}>
                Order
              </label>
              <select
                id="log-sort-order"
                value={appliedQuery.sort_order}
                onChange={handleSortOrderChange}
                style={{ ...INPUT_STYLE, cursor: 'pointer' }}
              >
                {SORT_ORDER_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="log-page-size" style={LABEL_STYLE}>
                Page Size
              </label>
              <select
                id="log-page-size"
                value={appliedQuery.limit}
                onChange={handlePageSizeChange}
                style={{ ...INPUT_STYLE, cursor: 'pointer' }}
              >
                {PAGE_SIZE_OPTIONS.map((size) => (
                  <option key={size} value={size}>
                    {size}
                  </option>
                ))}
              </select>
            </div>
          </div>
        </div>

        {/* Custom Time Range Inputs */}
        {draftFilters.timePreset === 'custom' && (
          <div className="grid-2">
            <div>
              <label htmlFor="log-filter-start-time" style={LABEL_STYLE}>
                Custom Start Time (Local time, converted to UTC)
              </label>
              <input
                id="log-filter-start-time"
                type="datetime-local"
                step="1"
                value={draftFilters.start_time}
                onChange={handleDraftChange('start_time')}
                style={INPUT_STYLE}
              />
            </div>

            <div>
              <label htmlFor="log-filter-end-time" style={LABEL_STYLE}>
                Custom End Time (Local time, converted to UTC)
              </label>
              <input
                id="log-filter-end-time"
                type="datetime-local"
                step="1"
                value={draftFilters.end_time}
                onChange={handleDraftChange('end_time')}
                style={INPUT_STYLE}
              />
            </div>
          </div>
        )}
      </form>

      {/* Memory Fallback Warning */}
      {isMemoryFallback && (
        <div
          className="mb-md"
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 'var(--spacing-sm)',
            padding: 'var(--spacing-sm) var(--spacing-md)',
            background: 'rgba(245,158,11,0.1)',
            border: '1px solid rgba(245,158,11,0.35)',
            borderRadius: 'var(--radius-sm)',
            color: 'var(--color-warning)',
            fontSize: '0.8rem',
          }}
        >
          <span>
            ⚠ PostgreSQL is unavailable. Showing logs from the bounded in-memory fallback buffer (up to 500 recent entries).
          </span>
        </div>
      )}

      {/* Validation & API Error Banners */}
      {validationError && (
        <div className="error-banner" role="alert">
          <span>⚠ Filter validation error: {validationError}</span>
        </div>
      )}

      {logsError && (
        <div className="error-banner" role="alert">
          <span>⚠ {logsError}</span>
        </div>
      )}

      {/* Results Card */}
      <div className="card">
        <div className="flex-between mb-md" style={{ flexWrap: 'wrap', gap: 'var(--spacing-sm)' }}>
          <div className="flex-center gap-sm" style={{ flexWrap: 'wrap' }}>
            <div className="section-title" style={{ marginBottom: 0, paddingBottom: 0, borderBottom: 'none' }}>
              Log Results
            </div>
            {loading && logsData && (
              <span className="badge badge-info">Refreshing…</span>
            )}
            {validationError && logsData && (
              <span className="badge badge-warning">
                Showing previous valid query (invalid draft not applied)
              </span>
            )}
          </div>
          {logsData && (
            <div style={{ fontSize: '0.78rem', color: 'var(--color-text-muted)' }}>
              {logs.length > 0 ? (
                <>
                  Showing{' '}
                  <strong style={{ color: 'var(--color-text)' }}>
                    {currentOffset + 1}–{currentOffset + logs.length}
                  </strong>{' '}
                  of <strong style={{ color: 'var(--color-text)' }}>{totalCount}</strong> matching logs
                </>
              ) : (
                <>
                  Showing <strong style={{ color: 'var(--color-text)' }}>0</strong> of{' '}
                  <strong style={{ color: 'var(--color-text)' }}>{totalCount}</strong> matching logs
                </>
              )}
            </div>
          )}
        </div>

        {loading && !logsData ? (
          <div className="loading-state">
            <div className="spinner" />
            <span>Loading logs…</span>
          </div>
        ) : !logsError && logs.length === 0 ? (
          <div className="empty-state">
            <div className="empty-icon">📜</div>
            <p>
              {currentOffset > 0
                ? 'No logs found on this page.'
                : filtersActive
                  ? 'No logs matched your active search or filter criteria.'
                  : 'No logs have been ingested yet.'}
            </p>
            <div className="flex-center gap-sm mt-md" style={{ justifyContent: 'center', flexWrap: 'wrap' }}>
              {currentOffset > 0 && (
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  aria-label="Go to previous log page"
                  disabled={!canGoPrev}
                  onClick={() => handlePageChange(prevOffset)}
                >
                  ← Previous
                </button>
              )}
              {filtersActive && (
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={handleReset}
                >
                  Reset Filters
                </button>
              )}
            </div>
          </div>
        ) : logs.length > 0 ? (
          <>
            <div className="data-table-wrapper">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Timestamp (UTC)</th>
                    <th>Severity</th>
                    <th>Service</th>
                    <th>Endpoint</th>
                    <th>Status</th>
                    <th>Latency</th>
                    <th>Request ID</th>
                    <th>Message</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map((log, idx) => {
                    const rowKey = log.log_id ?? `${log.timestamp_utc ?? 'row'}-${idx}`
                    const isExpanded = expandedKey === rowKey
                    const contextText = formatContextJson(log.context)
                    const endpointDisplay = log.path
                      ? `${log.method ? `${log.method} ` : ''}${log.path}`
                      : '—'
                    const inspectLabel = isExpanded
                      ? `Hide details for log ${log.log_id || idx + 1}`
                      : `Inspect details for log ${log.log_id || idx + 1}`

                    return (
                      <Fragment key={rowKey}>
                        <tr
                          className={isExpanded ? 'row-selected' : undefined}
                          onClick={() => toggleExpand(rowKey)}
                          title="Click to inspect full log details"
                        >
                          <td
                            className="text-mono"
                            style={{
                              fontSize: '0.76rem',
                              color: 'var(--color-text-muted)',
                              whiteSpace: 'nowrap',
                            }}
                          >
                            {formatTimestampUtc(log.timestamp_utc)}
                          </td>
                          <td>
                            <span className={`badge ${getSeverityBadgeClass(log.severity)}`}>
                              {log.severity || 'INFO'}
                            </span>
                          </td>
                          <td
                            className="text-mono"
                            style={{ fontSize: '0.78rem' }}
                            onClick={(e) => e.stopPropagation()}
                          >
                            {log.service ? (
                              <button
                                type="button"
                                className="inline-filter-link"
                                title={`Stage service filter "${log.service}" (click Apply Filters to search)`}
                                aria-label={`Stage service filter ${log.service}`}
                                onClick={() => applyQuickFilterToDraft('service', log.service)}
                              >
                                {log.service}
                              </button>
                            ) : (
                              '—'
                            )}
                          </td>
                          <td
                            className="text-mono"
                            style={{
                              fontSize: '0.78rem',
                              color: 'var(--color-info)',
                              maxWidth: 220,
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                            title={endpointDisplay}
                          >
                            {endpointDisplay}
                          </td>
                          <td>
                            <StatusCodeBadge code={log.status_code} />
                          </td>
                          <td className="text-mono" style={{ fontSize: '0.78rem', whiteSpace: 'nowrap' }}>
                            {typeof log.response_time_ms === 'number'
                              ? `${log.response_time_ms.toFixed(1)} ms`
                              : '—'}
                          </td>
                          <td
                            className="text-mono"
                            style={{
                              fontSize: '0.75rem',
                              color: 'var(--color-text-muted)',
                              maxWidth: 160,
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                            title={log.request_id || ''}
                            onClick={(e) => e.stopPropagation()}
                          >
                            {log.request_id ? (
                              <button
                                type="button"
                                className="inline-filter-link"
                                title={`Stage request ID filter "${log.request_id}" (click Apply Filters to trace)`}
                                aria-label={`Stage request ID filter ${log.request_id}`}
                                onClick={() => applyQuickFilterToDraft('request_id', log.request_id)}
                              >
                                {log.request_id}
                              </button>
                            ) : (
                              '—'
                            )}
                          </td>
                          <td
                            style={{
                              maxWidth: 320,
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                              fontSize: '0.8rem',
                            }}
                            title={log.message || ''}
                          >
                            {log.message || '—'}
                          </td>
                          <td onClick={(e) => e.stopPropagation()}>
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              aria-expanded={isExpanded}
                              aria-label={inspectLabel}
                              onClick={() => toggleExpand(rowKey)}
                            >
                              {isExpanded ? 'Hide' : 'Inspect'}
                            </button>
                          </td>
                        </tr>

                        {isExpanded && (
                          <tr style={{ cursor: 'default', background: 'var(--color-bg-elevated)' }}>
                            <td colSpan={9} style={{ padding: 'var(--spacing-md)' }}>
                              <div style={{ maxWidth: 'min(100%, 960px)', whiteSpace: 'normal' }}>
                                <div
                                  className="mb-sm"
                                  style={{
                                    fontSize: '0.82rem',
                                    color: 'var(--color-text)',
                                    lineHeight: 1.5,
                                    whiteSpace: 'pre-wrap',
                                    wordBreak: 'break-word',
                                  }}
                                >
                                  <strong style={{ color: 'var(--color-text-muted)' }}>Full Message: </strong>
                                  {log.message || '—'}
                                </div>

                                <div className="grid-4 mb-sm" style={{ fontSize: '0.76rem' }}>
                                  <div>
                                    <span className="text-dim">Log ID: </span>
                                    <span className="text-mono">{log.log_id || '—'}</span>
                                  </div>
                                  <div>
                                    <span className="text-dim">Severity: </span>
                                    <span className="text-mono">{log.severity || '—'}</span>
                                  </div>
                                  <div>
                                    <span className="text-dim">Service: </span>
                                    <span className="text-mono">{log.service || '—'}</span>
                                  </div>
                                  <div>
                                    <span className="text-dim">Source: </span>
                                    <span className="text-mono">{log.source || '—'}</span>
                                  </div>
                                  <div>
                                    <span className="text-dim">Event: </span>
                                    <span className="text-mono">{log.event || '—'}</span>
                                  </div>
                                  <div>
                                    <span className="text-dim">Request ID: </span>
                                    <span className="text-mono">{log.request_id || '—'}</span>
                                  </div>
                                  <div>
                                    <span className="text-dim">HTTP Method: </span>
                                    <span className="text-mono">{log.method || '—'}</span>
                                  </div>
                                  <div>
                                    <span className="text-dim">Endpoint Path: </span>
                                    <span className="text-mono" style={{ color: 'var(--color-info)' }}>
                                      {log.path || '—'}
                                    </span>
                                  </div>
                                  <div>
                                    <span className="text-dim">HTTP Status: </span>
                                    <span className="text-mono">{log.status_code ?? '—'}</span>
                                  </div>
                                  <div>
                                    <span className="text-dim">Response Time: </span>
                                    <span className="text-mono">
                                      {typeof log.response_time_ms === 'number'
                                        ? `${log.response_time_ms.toFixed(2)} ms`
                                        : '—'}
                                    </span>
                                  </div>
                                  <div>
                                    <span className="text-dim">Error Type: </span>
                                    <span
                                      className="text-mono"
                                      style={{ color: log.error_type ? 'var(--color-danger)' : 'var(--color-text-dim)' }}
                                    >
                                      {log.error_type || '—'}
                                    </span>
                                  </div>
                                  <div>
                                    <span className="text-dim">Timestamp (UTC): </span>
                                    <span className="text-mono" title={log.timestamp_utc || ''}>
                                      {formatTimestampUtc(log.timestamp_utc)}
                                    </span>
                                  </div>
                                  <div>
                                    <span className="text-dim">Ingested (UTC): </span>
                                    <span className="text-mono" title={log.ingested_at || ''}>
                                      {formatTimestampUtc(log.ingested_at)}
                                    </span>
                                  </div>
                                  <div>
                                    <span className="text-dim">Persisted: </span>
                                    <span className="text-mono">
                                      {typeof log.persisted === 'boolean'
                                        ? (log.persisted ? 'Yes' : 'No')
                                        : '—'}
                                    </span>
                                  </div>
                                  <div>
                                    <span className="text-dim">Storage Backend: </span>
                                    <span className="text-mono">{log.storage_backend || '—'}</span>
                                  </div>
                                </div>

                                <div className="mt-sm">
                                  <div className="text-dim" style={{ fontSize: '0.74rem', marginBottom: 4 }}>
                                    Sanitized Context:
                                  </div>
                                  {contextText ? (
                                    <pre
                                      style={{
                                        background: 'var(--color-bg)',
                                        border: '1px solid var(--color-border)',
                                        borderRadius: 'var(--radius-sm)',
                                        padding: 'var(--spacing-sm)',
                                        fontSize: '0.74rem',
                                        color: 'var(--color-text-muted)',
                                        overflowX: 'auto',
                                        maxHeight: 220,
                                      }}
                                    >
                                      {contextText}
                                    </pre>
                                  ) : (
                                    <span className="text-dim text-mono" style={{ fontSize: '0.75rem' }}>
                                      —
                                    </span>
                                  )}
                                </div>
                              </div>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    )
                  })}
                </tbody>
              </table>
            </div>

            {/* Pagination Footer */}
            <div
              className="flex-between mt-md"
              style={{ flexWrap: 'wrap', gap: 'var(--spacing-sm)', fontSize: '0.78rem', color: 'var(--color-text-muted)' }}
            >
              <div>
                <span>
                  Showing {currentOffset + 1}–{currentOffset + logs.length} of {totalCount} matching logs
                </span>
                {offsetCapReached && (
                  <span style={{ marginLeft: 8, color: 'var(--color-warning)' }}>
                    (Max offset {maxOffset} reached — narrow filters to inspect older logs)
                  </span>
                )}
              </div>

              <div className="flex-center gap-sm" style={{ flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  aria-label="Go to previous log page"
                  disabled={!canGoPrev}
                  onClick={() => handlePageChange(prevOffset)}
                >
                  ← Previous
                </button>
                <span className="text-mono" style={{ fontSize: '0.76rem' }}>
                  Page {currentPage} of {totalPages}
                </span>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  aria-label="Go to next log page"
                  disabled={!canGoNext}
                  onClick={() => handlePageChange(nextOffset)}
                >
                  Next →
                </button>
              </div>
            </div>
          </>
        ) : null}
      </div>
    </div>
  )
}
