import { Fragment, useEffect, useRef, useState } from 'react'
import { fetchIncidentLogs, parseApiError } from '../api/client'
import { useAuth } from '../context/AuthContext'
import { isValidTraceRequestId, sanitizePivotEndpoint } from '../pages/LogExplorerPage'

const DEFAULT_WINDOW_SECONDS = 30
const DEFAULT_LIMIT = 25

const CORRELATION_TYPE_OPTIONS = [
  { value: '', label: 'All correlation types' },
  { value: 'exact_request_id', label: 'Exact Request Match' },
  { value: 'endpoint_time_window', label: 'Endpoint & Time Window' },
  { value: 'error_proximity', label: 'Error Proximity' },
]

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

function getCorrelationBadgeClass(correlationType, isHeuristic) {
  if (correlationType === 'exact_request_id' || isHeuristic === false) {
    return 'badge-success'
  }
  if (correlationType === 'endpoint_time_window') {
    return 'badge-info'
  }
  if (correlationType === 'error_proximity') {
    return 'badge-warning'
  }
  return 'badge-muted'
}

function formatCorrelationLabel(log) {
  if (log?.confidence_label) return log.confidence_label
  switch (log?.correlation_type) {
    case 'exact_request_id':
      return 'Exact Request Match'
    case 'endpoint_time_window':
      return 'Heuristic Endpoint & Time Match'
    case 'error_proximity':
      return 'Heuristic Error Proximity'
    default:
      return log?.correlation_type || 'Correlated'
  }
}

function formatTimestamp(ts) {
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

function formatScore(score) {
  if (typeof score === 'number' && Number.isFinite(score)) {
    return score.toFixed(2)
  }
  return '—'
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

function formatFriendlyError(err) {
  const status = err?.status
  const rawMessage = err?.message || 'Failed to load correlated logs.'

  if (status === 401) {
    return 'Session expired or unauthorized (401). Please sign in again.'
  }
  if (status === 403) {
    return 'Insufficient permissions (403): manual correlation refresh requires ANALYST or ADMIN role.'
  }
  if (status === 404) {
    return `Incident logs unavailable (404): ${rawMessage} The incident may not exist in persistent storage.`
  }
  if (status === 503) {
    return `Database temporarily unavailable (503): ${rawMessage}`
  }
  return rawMessage
}

export default function IncidentCorrelatedLogs({ incidentId, onPivotToLogs }) {
  const { canRefreshCorrelations, isAuthenticated, isAuthDisabled } = useAuth()
  const normalizedId = incidentId ?? null

  const [queryState, setQueryState] = useState({
    incidentId: normalizedId,
    correlationType: '',
    offset: 0,
    refreshNonce: 0,
    nonce: 0,
  })
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const [refreshStatus, setRefreshStatus] = useState(null)
  const [expandedKey, setExpandedKey] = useState(null)

  const prevIncidentIdRef = useRef(normalizedId)
  const refreshingRef = useRef(false)
  const consumedRefreshNonceRef = useRef(0)

  useEffect(() => {
    if (prevIncidentIdRef.current === normalizedId) return
    prevIncidentIdRef.current = normalizedId
    refreshingRef.current = false
    consumedRefreshNonceRef.current = 0
    setData(null)
    setError(null)
    setRefreshStatus(null)
    setExpandedKey(null)
    setQueryState((prev) => ({
      incidentId: normalizedId,
      correlationType: '',
      offset: 0,
      refreshNonce: 0,
      nonce: prev.nonce + 1,
    }))
  }, [normalizedId])

  useEffect(() => {
    if (queryState.incidentId !== normalizedId) {
      return undefined
    }

    if (!queryState.incidentId) {
      refreshingRef.current = false
      setData(null)
      setError(null)
      setRefreshStatus(null)
      setLoading(false)
      return undefined
    }

    const controller = new AbortController()
    let active = true

    const isExplicitRefresh =
      queryState.refreshNonce > 0 &&
      queryState.refreshNonce !== consumedRefreshNonceRef.current
    if (isExplicitRefresh) {
      consumedRefreshNonceRef.current = queryState.refreshNonce
    }
    const effectiveRefresh = Boolean(canRefreshCorrelations && isExplicitRefresh)

    setLoading(true)
    setError(null)
    if (effectiveRefresh) {
      setRefreshStatus(null)
    }

    fetchIncidentLogs(
      queryState.incidentId,
      {
        correlation_type: queryState.correlationType || undefined,
        refresh: effectiveRefresh,
        window_seconds: DEFAULT_WINDOW_SECONDS,
        limit: DEFAULT_LIMIT,
        offset: queryState.offset,
      },
      { signal: controller.signal }
    )
      .then((res) => {
        if (!active) return
        refreshingRef.current = false
        setData(res)
        setError(null)
        if (effectiveRefresh && res?.refreshed === true) {
          const count =
            typeof res?.total_count === 'number'
              ? res.total_count
              : Array.isArray(res?.correlated_logs)
                ? res.correlated_logs.length
                : 0
          setRefreshStatus(
            `Correlations refreshed (${count} correlated log${count === 1 ? '' : 's'}).`
          )
        } else {
          setRefreshStatus(null)
        }
        setLoading(false)
      })
      .catch(async (err) => {
        if (!active || err?.name === 'AbortError') return
        refreshingRef.current = false
        const friendly = err?.status
          ? formatFriendlyError(err)
          : await parseApiError(err, 'Failed to load correlated logs.')
        if (!active) return
        setRefreshStatus(null)
        setError(friendly)
        setLoading(false)
      })

    return () => {
      active = false
      refreshingRef.current = false
      controller.abort()
    }
  }, [queryState, normalizedId, canRefreshCorrelations])

  const handleRefresh = () => {
    if (!canRefreshCorrelations || !normalizedId || loading || refreshingRef.current) return
    refreshingRef.current = true
    setExpandedKey(null)
    setRefreshStatus(null)
    setQueryState((prev) => {
      const nextNonce = prev.nonce + 1
      return {
        ...prev,
        refreshNonce: nextNonce,
        nonce: nextNonce,
      }
    })
  }

  const handleCorrelationTypeChange = (e) => {
    const nextType = e.target.value
    setExpandedKey(null)
    setRefreshStatus(null)
    setQueryState((prev) => ({
      ...prev,
      correlationType: nextType,
      offset: 0,
      nonce: prev.nonce + 1,
    }))
  }

  const handlePageChange = (nextOffset) => {
    if (nextOffset < 0 || loading) return
    setExpandedKey(null)
    setRefreshStatus(null)
    setQueryState((prev) => ({
      ...prev,
      offset: nextOffset,
      nonce: prev.nonce + 1,
    }))
  }

  const toggleExpand = (rowKey) => {
    setExpandedKey((prev) => (prev === rowKey ? null : rowKey))
  }

  if (!normalizedId) {
    return (
      <div className="card">
        <div className="section-title">Correlated Logs</div>
        <div className="empty-state">
          <div className="empty-icon">📜</div>
          <p>Select an incident with a persistent incident ID to inspect correlated logs.</p>
        </div>
      </div>
    )
  }

  const correlatedLogs = Array.isArray(data?.correlated_logs) ? data.correlated_logs : []
  const totalCount = typeof data?.total_count === 'number' ? data.total_count : correlatedLogs.length
  const windowSeconds = data?.window_seconds ?? DEFAULT_WINDOW_SECONDS
  const currentLimit = data?.limit ?? DEFAULT_LIMIT
  const currentOffset = data?.offset ?? queryState.offset
  const hasMore = Boolean(data?.has_more)
  const headerRequestId = isValidTraceRequestId(data?.request_id) ? data.request_id.trim() : ''
  const canTraceHeaderRequest = typeof onPivotToLogs === 'function' && Boolean(headerRequestId)

  return (
    <div className="card">
      {/* Header & Controls */}
      <div
        className="mb-md"
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 'var(--spacing-sm)',
        }}
      >
        <div>
          <div className="section-title" style={{ marginBottom: 4, paddingBottom: 0, borderBottom: 'none' }}>
            Correlated Logs
          </div>
          <div style={{ fontSize: '0.78rem', color: 'var(--color-text-muted)' }}>
            Logs associated with incident <code style={{ color: 'var(--color-info)' }}>{normalizedId}</code>
          </div>
        </div>

        <div className="flex-center gap-sm" style={{ flexWrap: 'wrap' }}>
          {isAuthenticated && !canRefreshCorrelations && (
            <span className="badge badge-muted">Read-Only</span>
          )}
          {isAuthDisabled && (
            <span className="badge badge-warning">Dev Mode</span>
          )}
          <select
            aria-label="Filter by correlation type"
            value={queryState.correlationType}
            onChange={handleCorrelationTypeChange}
            disabled={loading}
            style={{
              background: 'var(--color-bg-elevated)',
              border: '1px solid var(--color-border)',
              borderRadius: 'var(--radius-sm)',
              color: 'var(--color-text)',
              padding: '5px 10px',
              fontSize: '0.78rem',
              cursor: 'pointer',
            }}
          >
            {CORRELATION_TYPE_OPTIONS.map((opt) => (
              <option key={opt.value || 'all'} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>

          {canTraceHeaderRequest && (
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => onPivotToLogs({ request_id: headerRequestId })}
              title={`Trace request ${headerRequestId} across services in Log Explorer`}
            >
              Trace Request in Log Explorer
            </button>
          )}

          {canRefreshCorrelations && (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={handleRefresh}
              disabled={loading}
              aria-busy={loading}
            >
              {loading ? 'Refreshing…' : '↻ Refresh Correlations'}
            </button>
          )}
        </div>
      </div>

      {/* Correlation Summary Metadata */}
      {data && (
        <div
          className="mb-md"
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            gap: 'var(--spacing-md)',
            padding: 'var(--spacing-sm) var(--spacing-md)',
            background: 'var(--color-bg-elevated)',
            borderRadius: 'var(--radius-sm)',
            border: '1px solid var(--color-border-soft)',
            fontSize: '0.78rem',
          }}
        >
          <div>
            <span className="text-dim">Total Correlated: </span>
            <strong style={{ color: 'var(--color-text)' }}>{totalCount}</strong>
          </div>
          <div>
            <span className="text-dim">Correlation Window: </span>
            <span className="text-mono" style={{ color: 'var(--color-info)' }}>±{windowSeconds}s</span>
          </div>
          <div>
            <span className="text-dim">Incident Request ID: </span>
            <span className="text-mono" style={{ color: data.request_id ? 'var(--color-text)' : 'var(--color-text-dim)' }}>
              {data.request_id ?? '—'}
            </span>
          </div>
          {data.storage_mode && (
            <div>
              <span className="text-dim">Store: </span>
              <span className="badge badge-muted">{data.storage_mode}</span>
            </div>
          )}
        </div>
      )}

      {/* Non-Causal Disclaimer */}
      <div className="disclaimer-box mb-md">
        <strong>⚠ Correlation Guidance:</strong>{' '}
        Correlated logs provide supporting operational context. Correlation does not establish that a log entry is the causal root cause of an incident.
      </div>

      {!canRefreshCorrelations && (
        <div
          className="mb-md"
          role="status"
          style={{
            padding: 'var(--spacing-xs) var(--spacing-md)',
            borderRadius: 'var(--radius-sm)',
            background: 'var(--color-bg-elevated)',
            border: '1px solid var(--color-border-soft)',
            color: 'var(--color-text-muted)',
            fontSize: '0.77rem',
          }}
        >
          Read-only view: displaying persisted correlated logs. Manual correlation refresh requires{' '}
          <span className="text-mono">ANALYST</span> or <span className="text-mono">ADMIN</span> permissions.
        </div>
      )}

      {/* Refresh Success Banner */}
      {refreshStatus && !error && (
        <div
          className="mb-md"
          role="status"
          style={{
            padding: 'var(--spacing-sm) var(--spacing-md)',
            borderRadius: 'var(--radius-sm)',
            background: 'rgba(34,197,94,0.12)',
            border: '1px solid rgba(34,197,94,0.3)',
            color: 'var(--color-success)',
            fontSize: '0.82rem',
            fontWeight: 500,
          }}
        >
          ✓ {refreshStatus}
        </div>
      )}

      {/* Error Banner */}
      {error && (
        <div className="error-banner" role="alert">
          <span>⚠ {error}</span>
        </div>
      )}

      {/* Loading / Empty / Table */}
      {loading && !data ? (
        <div className="loading-state">
          <div className="spinner" />
          <span>Loading correlated logs…</span>
        </div>
      ) : !error && correlatedLogs.length === 0 ? (
        <div className="empty-state">
          <div className="empty-icon">🔍</div>
          <p>
            {queryState.correlationType === 'error_proximity' ? (
              <>
                No correlated logs matched &ldquo;Error Proximity&rdquo;. Logs matching
                higher-priority <strong>Exact Request Match</strong> or{' '}
                <strong>Endpoint &amp; Time Window</strong> categories are displayed
                under those categories.
              </>
            ) : queryState.correlationType ? (
              `No correlated logs matched correlation type "${queryState.correlationType}".`
            ) : (
              `No correlated logs found within ±${windowSeconds}s for this incident.`
            )}
          </p>
        </div>
      ) : correlatedLogs.length > 0 ? (
        <>
          <div className="data-table-wrapper">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Timestamp (UTC)</th>
                  <th>Severity</th>
                  <th>Service</th>
                  <th>Endpoint</th>
                  <th>Request ID</th>
                  <th>Correlation</th>
                  <th>Confidence</th>
                  <th>Message</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {correlatedLogs.map((log, idx) => {
                  const rowKey = log.log_id ?? `${log.timestamp_utc ?? 'row'}-${idx}`
                  const isExpanded = expandedKey === rowKey
                  const contextText = formatContextJson(log.context)
                  const endpointDisplay = log.path
                    ? `${log.method ? `${log.method} ` : ''}${log.path}`
                    : '—'
                  const rowRequestId = isValidTraceRequestId(log?.request_id)
                    ? log.request_id.trim()
                    : ''
                  const rowEndpoint = sanitizePivotEndpoint(log?.path)
                  const rowPivotPayload = rowRequestId
                    ? { request_id: rowRequestId }
                    : rowEndpoint
                      ? {
                          endpoint: rowEndpoint,
                          timestamp_utc: log?.timestamp_utc,
                          window_seconds: windowSeconds,
                        }
                      : null
                  const canTraceRow =
                    typeof onPivotToLogs === 'function' && rowPivotPayload !== null

                  return (
                    <Fragment key={rowKey}>
                      <tr
                        className={isExpanded ? 'row-selected' : undefined}
                        onClick={() => toggleExpand(rowKey)}
                        title="Click to inspect full log details"
                      >
                        <td className="text-mono" style={{ fontSize: '0.76rem', color: 'var(--color-text-muted)', whiteSpace: 'nowrap' }}>
                          {formatTimestamp(log.timestamp_utc)}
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
                        <td>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                            <span className={`badge ${getCorrelationBadgeClass(log.correlation_type, log.is_heuristic)}`}>
                              {formatCorrelationLabel(log)}
                            </span>
                            {log.correlation_type && (
                              <span className="text-mono" style={{ fontSize: '0.68rem', color: 'var(--color-text-dim)' }}>
                                {log.correlation_type}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="text-mono" style={{ fontSize: '0.8rem', color: 'var(--color-warning)' }}>
                          {formatScore(log.correlation_score)}
                        </td>
                        <td
                          style={{
                            maxWidth: 300,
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
                          <div className="flex-center gap-xs" style={{ whiteSpace: 'nowrap' }}>
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              onClick={() => toggleExpand(rowKey)}
                            >
                              {isExpanded ? 'Hide' : 'Inspect'}
                            </button>
                            {canTraceRow && (
                              <button
                                type="button"
                                className="btn btn-ghost btn-sm"
                                onClick={(e) => {
                                  e.stopPropagation()
                                  onPivotToLogs(rowPivotPayload)
                                }}
                                title={
                                  rowRequestId
                                    ? `Trace request ${rowRequestId} in Log Explorer`
                                    : `Inspect logs for ${rowEndpoint} (±${windowSeconds}s) in Log Explorer`
                                }
                                aria-label={
                                  rowRequestId
                                    ? `Trace request ${rowRequestId} in Log Explorer`
                                    : `Inspect logs for ${rowEndpoint} in Log Explorer`
                                }
                              >
                                Trace
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>

                      {isExpanded && (
                        <tr style={{ cursor: 'default', background: 'var(--color-bg-elevated)' }}>
                          <td colSpan={9} style={{ padding: 'var(--spacing-md)' }}>
                            <div style={{ maxWidth: 'min(100%, 960px)', whiteSpace: 'normal' }}>
                              <div className="mb-sm" style={{ fontSize: '0.82rem', color: 'var(--color-text)', lineHeight: 1.5, whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
                                <strong style={{ color: 'var(--color-text-muted)' }}>Full Message: </strong>
                                {log.message || '—'}
                              </div>

                              <div className="grid-4 mb-sm" style={{ fontSize: '0.76rem' }}>
                                <div>
                                  <span className="text-dim">Log ID: </span>
                                  <span className="text-mono">{log.log_id || '—'}</span>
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
                                  <span className="text-dim">Error Type: </span>
                                  <span className="text-mono" style={{ color: log.error_type ? 'var(--color-danger)' : 'var(--color-text-dim)' }}>
                                    {log.error_type || '—'}
                                  </span>
                                </div>
                                <div>
                                  <span className="text-dim">HTTP Status: </span>
                                  <span className="text-mono">{log.status_code ?? '—'}</span>
                                </div>
                                <div>
                                  <span className="text-dim">Latency: </span>
                                  <span className="text-mono">
                                    {typeof log.response_time_ms === 'number' ? `${log.response_time_ms.toFixed(2)} ms` : '—'}
                                  </span>
                                </div>
                                <div>
                                  <span className="text-dim">Heuristic Match: </span>
                                  <span className="text-mono">
                                    {typeof log.is_heuristic === 'boolean'
                                      ? (log.is_heuristic ? 'Yes' : 'No (Exact)')
                                      : '—'}
                                  </span>
                                </div>
                                <div>
                                  <span className="text-dim">Ingested (UTC): </span>
                                  <span className="text-mono">{formatTimestamp(log.ingested_at)}</span>
                                </div>
                              </div>

                              {contextText && (
                                <div className="mt-sm">
                                  <div className="text-dim" style={{ fontSize: '0.74rem', marginBottom: 4 }}>
                                    Sanitized Context:
                                  </div>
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
                                </div>
                              )}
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
          {(totalCount > currentLimit || currentOffset > 0 || hasMore) && (
            <div className="flex-between mt-md" style={{ fontSize: '0.78rem', color: 'var(--color-text-muted)' }}>
              <span>
                Showing {currentOffset + 1}–{currentOffset + correlatedLogs.length} of {totalCount}
              </span>
              <div className="flex-center gap-sm">
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  disabled={loading || currentOffset === 0}
                  onClick={() => handlePageChange(Math.max(0, currentOffset - currentLimit))}
                >
                  ← Previous
                </button>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  disabled={loading || !hasMore}
                  onClick={() => handlePageChange(currentOffset + currentLimit)}
                >
                  Next →
                </button>
              </div>
            </div>
          )}
        </>
      ) : null}
    </div>
  )
}
