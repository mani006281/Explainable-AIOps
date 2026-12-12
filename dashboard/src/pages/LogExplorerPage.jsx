import { Fragment, useEffect, useState } from 'react'
import { fetchLogs, parseApiError } from '../api/client'

const DEFAULT_LIMIT = 50
const DEFAULT_MAX_OFFSET = 10000

const SEVERITY_OPTIONS = [
  { value: '', label: 'All severities' },
  { value: 'DEBUG', label: 'DEBUG' },
  { value: 'INFO', label: 'INFO' },
  { value: 'WARNING', label: 'WARNING' },
  { value: 'ERROR', label: 'ERROR' },
  { value: 'CRITICAL', label: 'CRITICAL' },
]

const SORT_BY_OPTIONS = [
  { value: 'timestamp_utc', label: 'Event Timestamp' },
  { value: 'ingested_at', label: 'Ingested Time' },
  { value: 'severity', label: 'Severity' },
  { value: 'service', label: 'Service' },
  { value: 'status_code', label: 'HTTP Status' },
  { value: 'response_time_ms', label: 'Latency (ms)' },
]

const SORT_ORDER_OPTIONS = [
  { value: 'desc', label: 'Descending' },
  { value: 'asc', label: 'Ascending' },
]

const PAGE_SIZE_OPTIONS = [25, 50, 100, 200]

const INITIAL_DRAFT_FILTERS = {
  q: '',
  severity: '',
  service: '',
  endpoint: '',
  request_id: '',
  start_time: '',
  end_time: '',
}

const INITIAL_APPLIED_QUERY = {
  ...INITIAL_DRAFT_FILTERS,
  sort_by: 'timestamp_utc',
  sort_order: 'desc',
  limit: DEFAULT_LIMIT,
  offset: 0,
  nonce: 0,
}

const INPUT_STYLE = {
  background: 'var(--color-bg-elevated)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-sm)',
  color: 'var(--color-text)',
  padding: '6px 10px',
  fontSize: '0.8rem',
  width: '100%',
  outline: 'none',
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
      query.severity ||
      query.service ||
      query.endpoint ||
      query.request_id ||
      query.start_time ||
      query.end_time
  )
}

export default function LogExplorerPage() {
  const [draftFilters, setDraftFilters] = useState(INITIAL_DRAFT_FILTERS)
  const [appliedQuery, setAppliedQuery] = useState(INITIAL_APPLIED_QUERY)
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [expandedKey, setExpandedKey] = useState(null)

  useEffect(() => {
    const startIso = toUtcIsoString(appliedQuery.start_time)
    const endIso = toUtcIsoString(appliedQuery.end_time)

    if (startIso === null || endIso === null) {
      setError('Invalid start or end time format.')
      setLoading(false)
      return undefined
    }

    if (startIso && endIso && new Date(startIso) > new Date(endIso)) {
      setError('Start time must be earlier than or equal to end time.')
      setLoading(false)
      return undefined
    }

    const controller = new AbortController()
    let active = true

    setLoading(true)
    setError(null)

    fetchLogs(
      {
        q: appliedQuery.q,
        severity: appliedQuery.severity,
        service: appliedQuery.service,
        endpoint: appliedQuery.endpoint,
        request_id: appliedQuery.request_id,
        start_time: startIso,
        end_time: endIso,
        sort_by: appliedQuery.sort_by,
        sort_order: appliedQuery.sort_order,
        limit: appliedQuery.limit,
        offset: appliedQuery.offset,
      },
      { signal: controller.signal }
    )
      .then((res) => {
        if (!active) return
        setData(res)
        setError(null)
        setLoading(false)
      })
      .catch(async (err) => {
        if (!active || err?.name === 'AbortError') return
        const message = err?.status
          ? err.message
          : await parseApiError(err, 'Failed to fetch logs.')
        if (!active) return
        setError(message)
        setLoading(false)
      })

    return () => {
      active = false
      controller.abort()
    }
  }, [appliedQuery])

  const handleDraftChange = (field) => (e) => {
    const value = e.target.value
    setDraftFilters((prev) => ({
      ...prev,
      [field]: value,
    }))
  }

  const handleSeverityChange = (e) => {
    const nextSeverity = e.target.value
    setExpandedKey(null)
    setDraftFilters((prev) => ({
      ...prev,
      severity: nextSeverity,
    }))
    setAppliedQuery((prev) => ({
      ...prev,
      severity: nextSeverity,
      offset: 0,
      nonce: prev.nonce + 1,
    }))
  }

  const handleSortByChange = (e) => {
    const nextSortBy = e.target.value
    setExpandedKey(null)
    setAppliedQuery((prev) => ({
      ...prev,
      sort_by: nextSortBy,
      offset: 0,
      nonce: prev.nonce + 1,
    }))
  }

  const handleSortOrderChange = (e) => {
    const nextSortOrder = e.target.value
    setExpandedKey(null)
    setAppliedQuery((prev) => ({
      ...prev,
      sort_order: nextSortOrder,
      offset: 0,
      nonce: prev.nonce + 1,
    }))
  }

  const handlePageSizeChange = (e) => {
    const nextLimit = Number(e.target.value) || DEFAULT_LIMIT
    setExpandedKey(null)
    setAppliedQuery((prev) => ({
      ...prev,
      limit: nextLimit,
      offset: 0,
      nonce: prev.nonce + 1,
    }))
  }

  const handleApplyFilters = (e) => {
    e.preventDefault()

    const startIso = toUtcIsoString(draftFilters.start_time)
    const endIso = toUtcIsoString(draftFilters.end_time)

    if (startIso === null || endIso === null) {
      setError('Invalid start or end time format.')
      return
    }

    if (startIso && endIso && new Date(startIso) > new Date(endIso)) {
      setError('Start time must be earlier than or equal to end time.')
      return
    }

    setExpandedKey(null)
    setAppliedQuery((prev) => ({
      ...prev,
      ...draftFilters,
      offset: 0,
      nonce: prev.nonce + 1,
    }))
  }

  const handleReset = () => {
    setError(null)
    setExpandedKey(null)
    setDraftFilters(INITIAL_DRAFT_FILTERS)
    setAppliedQuery((prev) => ({
      ...INITIAL_APPLIED_QUERY,
      nonce: prev.nonce + 1,
    }))
  }

  const handleRefresh = () => {
    if (loading) return
    setExpandedKey(null)
    setAppliedQuery((prev) => ({
      ...prev,
      nonce: prev.nonce + 1,
    }))
  }

  const logs = Array.isArray(data?.logs) ? data.logs : []
  const totalCount = typeof data?.total_count === 'number' ? data.total_count : logs.length
  const currentLimit =
    typeof data?.limit === 'number' && data.limit > 0 ? data.limit : appliedQuery.limit
  const currentOffset =
    typeof data?.offset === 'number' && data.offset >= 0 ? data.offset : appliedQuery.offset
  const maxOffset =
    typeof data?.max_offset === 'number' && data.max_offset >= 0
      ? data.max_offset
      : DEFAULT_MAX_OFFSET
  const hasMore = Boolean(data?.has_more)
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
    setAppliedQuery((prev) => ({
      ...prev,
      offset: targetOffset,
      nonce: prev.nonce + 1,
    }))
  }

  const toggleExpand = (rowKey) => {
    setExpandedKey((prev) => (prev === rowKey ? null : rowKey))
  }

  const storageMode = data?.storage_mode || null
  const isMemoryFallback = storageMode === 'memory_fallback'
  const filtersActive = hasActiveFilters(appliedQuery)

  return (
    <div className="page-container">
      {/* Page Header */}
      <div className="page-header">
        <h1>📜 Log Explorer</h1>
        <p className="subtitle">
          Search, filter, and inspect ingested application and cloud observability logs.
        </p>
      </div>

      {/* Filter & Query Form */}
      <form className="card mb-lg" onSubmit={handleApplyFilters}>
        <div className="flex-between mb-md" style={{ flexWrap: 'wrap', gap: 'var(--spacing-sm)' }}>
          <div className="section-title" style={{ marginBottom: 0, paddingBottom: 0, borderBottom: 'none' }}>
            Search &amp; Filters
          </div>
          <div className="flex-center gap-sm" style={{ flexWrap: 'wrap' }}>
            {storageMode && (
              <span
                className={`badge ${isMemoryFallback ? 'badge-warning' : 'badge-info'}`}
                title="Active log storage backend"
              >
                Storage: {storageMode}
              </span>
            )}
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={handleReset}
              disabled={loading}
            >
              Reset
            </button>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={handleRefresh}
              disabled={loading}
            >
              {loading ? 'Loading…' : '↻ Refresh'}
            </button>
            <button
              type="submit"
              className="btn btn-primary btn-sm"
              disabled={loading}
            >
              Apply Filters
            </button>
          </div>
        </div>

        {/* Row 1: Keyword, Severity, Service, Endpoint */}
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
            <label htmlFor="log-filter-severity" style={LABEL_STYLE}>
              Severity
            </label>
            <select
              id="log-filter-severity"
              value={draftFilters.severity}
              onChange={handleSeverityChange}
              style={{ ...INPUT_STYLE, cursor: 'pointer' }}
            >
              {SEVERITY_OPTIONS.map((opt) => (
                <option key={opt.value || 'all'} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="log-filter-service" style={LABEL_STYLE}>
              Service
            </label>
            <input
              id="log-filter-service"
              type="text"
              maxLength={64}
              placeholder="e.g. ecommerce-demo"
              value={draftFilters.service}
              onChange={handleDraftChange('service')}
              style={INPUT_STYLE}
            />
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
        </div>

        {/* Row 2: Request ID, Start Time, End Time */}
        <div className="grid-3 mb-md">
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

          <div>
            <label htmlFor="log-filter-start-time" style={LABEL_STYLE}>
              Start Time (Local time, converted to UTC)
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
              End Time (Local time, converted to UTC)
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

        {/* Row 3: Sort By, Sort Order, Page Size */}
        <div className="grid-3">
          <div>
            <label htmlFor="log-sort-by" style={LABEL_STYLE}>
              Sort By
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

          <div>
            <label htmlFor="log-sort-order" style={LABEL_STYLE}>
              Sort Order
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
                  {size} logs per page
                </option>
              ))}
            </select>
          </div>
        </div>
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

      {/* Error Banner */}
      {error && (
        <div className="error-banner">
          <span>⚠ {error}</span>
        </div>
      )}

      {/* Results Card */}
      <div className="card">
        <div className="flex-between mb-md" style={{ flexWrap: 'wrap', gap: 'var(--spacing-sm)' }}>
          <div className="section-title" style={{ marginBottom: 0, paddingBottom: 0, borderBottom: 'none' }}>
            Log Results
          </div>
          {data && (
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

        {loading && !data ? (
          <div className="loading-state">
            <div className="spinner" />
            <span>Loading logs…</span>
          </div>
        ) : !error && logs.length === 0 ? (
          <>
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
          </>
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
                          <td className="text-mono" style={{ fontSize: '0.78rem' }}>
                            {log.service || '—'}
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
                          >
                            {log.request_id || '—'}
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
