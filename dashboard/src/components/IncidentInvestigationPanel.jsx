import { useCallback, useEffect, useRef, useState } from 'react'
import { fetchIncidentInvestigation, parseApiError } from '../api/client'
import { sanitizePivotEndpoint } from '../pages/LogExplorerPage'

const INCIDENT_ID_PATTERN = /^[A-Za-z0-9_-]{3,64}$/

const WINDOW_MINUTES_OPTIONS = Object.freeze([
  { value: 15, label: '15 minutes' },
  { value: 30, label: '30 minutes (default)' },
  { value: 60, label: '60 minutes' },
  { value: 360, label: '6 hours (360 min)' },
  { value: 1440, label: '24 hours (1440 min)' },
])

const RELATED_LIMIT_OPTIONS = Object.freeze([5, 10, 20])
const TIMELINE_LIMIT_OPTIONS = Object.freeze([25, 50, 100])

const DEFAULT_WINDOW_MINUTES = 30
const DEFAULT_RELATED_LIMIT = 10
const DEFAULT_TIMELINE_LIMIT = 50

const DEFAULT_ADVISORY_DISCLAIMER =
  'Statistical signals and temporal correlations are investigation leads, not proven causal root causes.'

const SUMMARY_CATEGORIES = Object.freeze([
  {
    key: 'observed_facts',
    title: 'Observed Facts',
    subtitle: 'Verified telemetry and deterministic relational records',
    emptyText: 'No observed facts recorded.',
    accentClass: 'investigation-summary-card--facts',
  },
  {
    key: 'statistical_signals',
    title: 'Statistical Signals',
    subtitle: 'Anomaly deviation metrics and co-occurrence counts (non-causal)',
    emptyText: 'No statistical signals recorded.',
    accentClass: 'investigation-summary-card--signals',
  },
  {
    key: 'investigation_hypotheses',
    title: 'Investigation Hypotheses',
    subtitle: 'Tentative heuristic leads requiring operator verification',
    emptyText: 'No heuristic hypotheses generated.',
    accentClass: 'investigation-summary-card--hypotheses',
  },
  {
    key: 'evidence_gaps',
    title: 'Evidence Gaps & Limitations',
    subtitle: 'Coverage bounds, storage mode limits, and missing mappings',
    emptyText: 'No evidence gaps reported.',
    accentClass: 'investigation-summary-card--gaps',
  },
  {
    key: 'recommended_checks',
    title: 'Recommended Checks',
    subtitle: 'Advisory next steps for manual corroboration',
    emptyText: 'No additional investigation checks suggested.',
    accentClass: 'investigation-summary-card--checks',
  },
])

function normalizeIncidentIdProp(rawId) {
  if (typeof rawId === 'string') {
    return rawId.trim()
  }
  if (rawId === null || rawId === undefined) {
    return ''
  }
  return String(rawId).trim()
}

function isValidIncidentId(cleanedId) {
  return (
    typeof cleanedId === 'string' &&
    cleanedId.length > 0 &&
    !cleanedId.includes('\0') &&
    INCIDENT_ID_PATTERN.test(cleanedId)
  )
}

function sanitizeDisplayText(value) {
  if (typeof value !== 'string') return ''
  const cleaned = value.replace(/[\r\n\t]+/g, ' ').trim()
  if (!cleaned) return ''
  return cleaned.length > 260 ? `${cleaned.slice(0, 260)}…` : cleaned
}

function formatUtcTimestamp(ts) {
  if (!ts) return '—'
  try {
    const parsed = new Date(ts)
    if (Number.isNaN(parsed.getTime())) return String(ts)
    return `${parsed.toLocaleString('en-US', {
      timeZone: 'UTC',
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    })} UTC`
  } catch {
    return String(ts)
  }
}

function formatFiniteNumber(value, decimals = 2, suffix = '') {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return '—'
  }
  return `${value.toFixed(decimals)}${suffix}`
}

function formatCount(value) {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return '—'
  }
  return value.toLocaleString('en-US')
}

function getSeverityBadgeClass(severity) {
  switch (severity) {
    case 'Critical':
    case 'High':
      return 'badge-danger'
    case 'Medium':
      return 'badge-warning'
    case 'Low':
      return 'badge-info'
    default:
      return 'badge-muted'
  }
}

function getIncidentStatusBadgeClass(status) {
  switch (status) {
    case 'Open':
      return 'badge-danger'
    case 'Acknowledged':
      return 'badge-warning'
    case 'Resolved':
      return 'badge-success'
    default:
      return 'badge-muted'
  }
}

function getHttpStatusBadgeClass(code) {
  if (typeof code !== 'number' || !Number.isFinite(code) || code <= 0) {
    return 'badge-muted'
  }
  if (code < 300) return 'badge-success'
  if (code < 400) return 'badge-info'
  if (code < 500) return 'badge-warning'
  return 'badge-danger'
}

function getTimelineSourceMeta(sourceType) {
  switch (sourceType) {
    case 'incident_created':
      return { label: 'Incident Created', badgeClass: 'badge-danger' }
    case 'trace_log':
      return { label: 'Trace Log', badgeClass: 'badge-success' }
    case 'correlated_log':
      return { label: 'Correlated Log', badgeClass: 'badge-info' }
    case 'related_incident':
      return { label: 'Related Incident', badgeClass: 'badge-warning' }
    case 'target_lifecycle':
      return { label: 'Lifecycle Event', badgeClass: 'badge-accent' }
    default:
      return { label: sourceType || 'Event', badgeClass: 'badge-muted' }
  }
}

function formatInvestigationError(err, incidentId) {
  const status = err?.status
  const safeMsg = sanitizeDisplayText(err?.message)

  if (status === 400) {
    return safeMsg
      ? `Invalid investigation request (400): ${safeMsg}`
      : 'Invalid investigation request (400).'
  }
  if (status === 401) {
    return 'Session expired or unauthorized (401). Please sign in again.'
  }
  if (status === 403) {
    return 'Insufficient permissions (403): access to incident investigation was denied.'
  }
  if (status === 404) {
    return incidentId
      ? `Incident '${incidentId}' was not found (404).`
      : 'Requested incident was not found (404).'
  }
  if (status === 503) {
    return safeMsg
      ? `Storage unavailable (503): ${safeMsg}`
      : 'Persistent incident storage is temporarily unavailable (503).'
  }
  if (typeof status === 'number' && status >= 500) {
    return `Server error (${status}) loading incident investigation. Please try again.`
  }
  return safeMsg || 'Failed to load incident investigation.'
}

export default function IncidentInvestigationPanel({
  incidentId = null,
  refreshTrigger = 0,
  onSelectIncident = null,
  onPivotToLogs = null,
}) {
  const normalizedId = normalizeIncidentIdProp(incidentId)
  const hasAnyInputId = normalizedId.length > 0
  const validId = isValidIncidentId(normalizedId) ? normalizedId : ''

  const [windowMinutes, setWindowMinutes] = useState(DEFAULT_WINDOW_MINUTES)
  const [relatedLimit, setRelatedLimit] = useState(DEFAULT_RELATED_LIMIT)
  const [timelineLimit, setTimelineLimit] = useState(DEFAULT_TIMELINE_LIMIT)
  const [refreshNonce, setRefreshNonce] = useState(0)

  const [data, setData] = useState(null)
  const [loadedForId, setLoadedForId] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)

  const mountedRef = useRef(false)
  const activeIdRef = useRef(validId)
  const requestGenRef = useRef(0)
  const controllerRef = useRef(null)
  activeIdRef.current = validId

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      requestGenRef.current += 1
      if (controllerRef.current) {
        controllerRef.current.abort()
        controllerRef.current = null
      }
    }
  }, [])

  // Clear stale data immediately when target incident changes
  useEffect(() => {
    setData(null)
    setLoadedForId('')
    setError(null)
  }, [normalizedId])

  useEffect(() => {
    if (controllerRef.current) {
      controllerRef.current.abort()
      controllerRef.current = null
    }

    if (!validId) {
      setLoading(false)
      if (hasAnyInputId) {
        setError(
          "Invalid incident ID format (400). Expected 3–64 alphanumeric, '-' or '_' characters."
        )
      }
      return undefined
    }

    const controller = new AbortController()
    controllerRef.current = controller
    const targetId = validId
    const gen = ++requestGenRef.current
    let active = true

    setLoading(true)
    setError(null)

    fetchIncidentInvestigation(
      targetId,
      {
        window_minutes: windowMinutes,
        related_limit: relatedLimit,
        timeline_limit: timelineLimit,
      },
      { signal: controller.signal }
    )
      .then((res) => {
        if (
          !active ||
          !mountedRef.current ||
          controller.signal.aborted ||
          requestGenRef.current !== gen ||
          activeIdRef.current !== targetId
        ) {
          return
        }
        setData(res && typeof res === 'object' ? res : null)
        setLoadedForId(targetId)
        setError(null)
        setLoading(false)
      })
      .catch(async (err) => {
        if (
          !active ||
          !mountedRef.current ||
          err?.name === 'AbortError' ||
          controller.signal.aborted ||
          requestGenRef.current !== gen ||
          activeIdRef.current !== targetId
        ) {
          return
        }
        const message = err?.status
          ? formatInvestigationError(err, targetId)
          : sanitizeDisplayText(
              await parseApiError(err, 'Failed to load incident investigation.')
            ) || 'Failed to load incident investigation.'
        if (
          !active ||
          !mountedRef.current ||
          requestGenRef.current !== gen ||
          activeIdRef.current !== targetId
        ) {
          return
        }
        setError(message)
        setLoading(false)
      })
      .finally(() => {
        if (controllerRef.current === controller) {
          controllerRef.current = null
        }
      })

    return () => {
      active = false
      controller.abort()
      if (controllerRef.current === controller) {
        controllerRef.current = null
      }
    }
  }, [
    validId,
    hasAnyInputId,
    windowMinutes,
    relatedLimit,
    timelineLimit,
    refreshNonce,
    refreshTrigger,
  ])

  const handleRefresh = useCallback(() => {
    if (!validId || loading) return
    setError(null)
    setRefreshNonce((n) => n + 1)
  }, [validId, loading])

  const handleSelectRelated = useCallback(
    (relatedId) => {
      if (typeof onSelectIncident !== 'function') return
      const cleaned = normalizeIncidentIdProp(relatedId)
      if (!isValidIncidentId(cleaned)) return
      onSelectIncident(cleaned)
    },
    [onSelectIncident]
  )

  if (!hasAnyInputId) {
    return (
      <section className="card mb-lg" aria-labelledby="investigation-heading">
        <div id="investigation-heading" className="section-title">
          Incident Correlation &amp; Root Cause Investigation
        </div>
        <div className="empty-state">
          <div className="empty-icon" aria-hidden="true">🔎</div>
          <p>
            Select or load an incident ID to inspect related incidents, cross-service activity,
            chronological timeline, and non-causal investigation leads.
          </p>
        </div>
      </section>
    )
  }

  const hasCurrentData = Boolean(data) && loadedForId === validId
  const isInitialLoading = loading && !hasCurrentData
  const isRefreshing = loading && hasCurrentData

  const target = hasCurrentData && data?.target_incident ? data.target_incident : null
  const windowInfo = hasCurrentData && data?.window ? data.window : null
  const summaryStats = hasCurrentData && data?.summary ? data.summary : null
  const invSummary =
    hasCurrentData && data?.investigation_summary ? data.investigation_summary : null

  const relatedIncidents =
    hasCurrentData && Array.isArray(data?.related_incidents) ? data.related_incidents : []
  const crossServiceActivity =
    hasCurrentData && Array.isArray(data?.cross_service_activity)
      ? data.cross_service_activity
      : []
  const timeline = hasCurrentData && Array.isArray(data?.timeline) ? data.timeline : []

  const storageMode = hasCurrentData && data?.storage_mode ? data.storage_mode : null
  const isMemoryFallback = storageMode === 'memory_fallback'
  const isPartialCoverage = hasCurrentData && Boolean(data?.partial_coverage)
  const serviceAttrAvailable =
    hasCurrentData && data?.service_attribution_available === true
  const isCausalProof = hasCurrentData
    ? Boolean(data?.is_causal_proof || invSummary?.is_causal_proof)
    : false
  const advisoryDisclaimer =
    sanitizeDisplayText(data?.advisory_disclaimer) ||
    sanitizeDisplayText(invSummary?.disclaimer) ||
    DEFAULT_ADVISORY_DISCLAIMER

  const canInspectRelated = typeof onSelectIncident === 'function'
  const controlsDisabled = !validId || loading

  return (
    <section
      className="card mb-lg investigation-panel"
      aria-labelledby="investigation-heading"
      aria-busy={loading}
    >
      {/* Header & Bounded Controls */}
      <div className="investigation-header">
        <div className="investigation-title-block">
          <div className="flex-center gap-sm" style={{ flexWrap: 'wrap' }}>
            <h2 id="investigation-heading" className="section-title investigation-heading">
              Incident Correlation &amp; Investigation
            </h2>
            {validId && <span className="badge badge-info text-mono">{validId}</span>}
            {storageMode && (
              <span
                className={`badge ${isMemoryFallback ? 'badge-warning' : 'badge-muted'}`}
              >
                Storage: {storageMode}
              </span>
            )}
            {hasCurrentData && (
              <span
                className={`badge ${serviceAttrAvailable ? 'badge-accent' : 'badge-muted'}`}
              >
                Services: {serviceAttrAvailable ? 'Attributed' : 'Unavailable'}
              </span>
            )}
            <span className="badge badge-muted">
              {isCausalProof ? 'Causal' : 'Advisory · Non-Causal'}
            </span>
            {isRefreshing && (
              <span className="badge badge-info" role="status">
                Refreshing…
              </span>
            )}
          </div>
          <p className="investigation-subtitle">
            Bounded cross-service correlation, chronological evidence timeline, and advisory
            investigation leads.
          </p>
        </div>

        <div className="investigation-controls" role="group" aria-label="Investigation query bounds">
          <label htmlFor="investigation-window-select" className="investigation-control-field">
            <span className="investigation-control-label">Window</span>
            <select
              id="investigation-window-select"
              className="investigation-select"
              value={windowMinutes}
              onChange={(e) => setWindowMinutes(Number(e.target.value))}
              disabled={controlsDisabled}
            >
              {WINDOW_MINUTES_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </label>

          <label htmlFor="investigation-related-select" className="investigation-control-field">
            <span className="investigation-control-label">Related</span>
            <select
              id="investigation-related-select"
              className="investigation-select"
              value={relatedLimit}
              onChange={(e) => setRelatedLimit(Number(e.target.value))}
              disabled={controlsDisabled}
            >
              {RELATED_LIMIT_OPTIONS.map((val) => (
                <option key={val} value={val}>
                  {val} max
                </option>
              ))}
            </select>
          </label>

          <label htmlFor="investigation-timeline-select" className="investigation-control-field">
            <span className="investigation-control-label">Timeline</span>
            <select
              id="investigation-timeline-select"
              className="investigation-select"
              value={timelineLimit}
              onChange={(e) => setTimelineLimit(Number(e.target.value))}
              disabled={controlsDisabled}
            >
              {TIMELINE_LIMIT_OPTIONS.map((val) => (
                <option key={val} value={val}>
                  {val} max
                </option>
              ))}
            </select>
          </label>

          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={handleRefresh}
            disabled={controlsDisabled}
          >
            {isRefreshing ? 'Refreshing…' : '↻ Refresh'}
          </button>
        </div>
      </div>

      {/* Error Banner (preserves existing data if a manual refresh fails) */}
      {error && (
        <div className="error-banner investigation-error-banner" role="alert">
          <span>⚠ {error}</span>
          {validId && (
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={handleRefresh}
              disabled={loading}
            >
              Retry
            </button>
          )}
        </div>
      )}

      {/* Initial Loading State */}
      {isInitialLoading && (
        <div className="loading-state" role="status" aria-live="polite">
          <div className="spinner" />
          <span>Running bounded incident correlation investigation…</span>
        </div>
      )}

      {/* Main Investigation Content */}
      {hasCurrentData && (
        <div className="investigation-body">
          {/* Advisory Disclaimer */}
          <div className="disclaimer-box" role="note">
            <strong>⚠ Advisory Notice (is_causal_proof: {String(isCausalProof)}):</strong>{' '}
            {advisoryDisclaimer} Correlations and statistical signals are investigation leads, not
            proven causal root causes.
          </div>

          {/* Memory Fallback & Partial Coverage Warnings */}
          {isMemoryFallback && (
            <div className="warning-banner" role="status" style={{ marginBottom: 0 }}>
              <span>
                <strong>⚠ Memory Fallback Active:</strong> Persistent relational storage is
                unavailable. In-memory buffer retains up to{' '}
                {formatCount(data?.fallback_capacity ?? 50)} recent incidents; relational request
                links, log links, lifecycle events, and service attribution are unavailable and
                historical coverage is incomplete.
              </span>
            </div>
          )}

          {!isMemoryFallback && isPartialCoverage && (
            <div className="warning-banner" role="status" style={{ marginBottom: 0 }}>
              <span>
                <strong>⚠ Partial Coverage:</strong> Results are bounded by scan or timeline
                limits (candidate limit: {formatCount(windowInfo?.candidate_limit ?? 200)},
                timeline limit: {formatCount(windowInfo?.timeline_limit ?? timelineLimit)}).
                Review Evidence Gaps below for specific truncation notices.
              </span>
            </div>
          )}

          {/* Target Incident Snapshot & Correlation Summary Strip */}
          {target && (
            <div className="investigation-subpanel">
              <div className="investigation-subpanel-head">
                <h3 className="investigation-subpanel-title">Target Incident &amp; Scope</h3>
                <div className="flex-center gap-xs" style={{ flexWrap: 'wrap' }}>
                  {target.severity && (
                    <span className={`badge ${getSeverityBadgeClass(target.severity)}`}>
                      {target.severity}
                    </span>
                  )}
                  {target.status && (
                    <span className={`badge ${getIncidentStatusBadgeClass(target.status)}`}>
                      {target.status}
                    </span>
                  )}
                  <span className={`badge ${target.has_request_id ? 'badge-info' : 'badge-muted'}`}>
                    Request Mapping: {target.has_request_id ? 'Present (redacted)' : 'None'}
                  </span>
                </div>
              </div>

              <div className="investigation-kv-grid">
                <div className="investigation-kv-item">
                  <div className="investigation-kv-label">Endpoint &amp; HTTP</div>
                  <div className="investigation-kv-value text-mono">
                    {target.path || '—'}{' '}
                    <span className={`badge ${getHttpStatusBadgeClass(target.status_code)}`}>
                      {target.status_code ?? '—'}
                    </span>
                  </div>
                </div>
                <div className="investigation-kv-item">
                  <div className="investigation-kv-label">Detected (UTC)</div>
                  <div className="investigation-kv-value text-mono">
                    {formatUtcTimestamp(target.timestamp_utc)}
                  </div>
                </div>
                <div className="investigation-kv-item">
                  <div className="investigation-kv-label">Latency / Error Ratio</div>
                  <div className="investigation-kv-value text-mono">
                    {formatFiniteNumber(target.response_time_ms, 1, ' ms')} ·{' '}
                    {formatFiniteNumber(target.error_ratio, 2, 'x')}
                  </div>
                </div>
                <div className="investigation-kv-item">
                  <div className="investigation-kv-label">Primary / Top Features</div>
                  <div className="investigation-kv-value text-mono">
                    {Array.isArray(target.top_features) && target.top_features.length > 0
                      ? target.top_features.join(', ')
                      : target.primary_feature || '—'}
                  </div>
                </div>
              </div>

              {summaryStats && (
                <div className="investigation-kpi-strip">
                  <div className="investigation-kpi-pill">
                    <span>Related Incidents:</span>
                    <strong>
                      {formatCount(summaryStats.returned_related_incidents)} /{' '}
                      {formatCount(summaryStats.total_related_incidents)}
                    </strong>
                    <span className="text-dim">
                      ({formatCount(summaryStats.deterministic_links)} det ·{' '}
                      {formatCount(summaryStats.heuristic_links)} heur)
                    </span>
                  </div>
                  <div className="investigation-kpi-pill">
                    <span>Services:</span>
                    <strong>{formatCount(summaryStats.attributed_services_count)}</strong>
                  </div>
                  <div className="investigation-kpi-pill">
                    <span>Trace Logs:</span>
                    <strong>{formatCount(summaryStats.trace_logs_count)}</strong>
                  </div>
                  <div className="investigation-kpi-pill">
                    <span>Correlated Logs:</span>
                    <strong>{formatCount(summaryStats.correlated_logs_count)}</strong>
                  </div>
                  <div className="investigation-kpi-pill">
                    <span>Timeline Events:</span>
                    <strong>
                      {formatCount(summaryStats.returned_timeline_events)} /{' '}
                      {formatCount(summaryStats.timeline_events_count)}
                    </strong>
                  </div>
                  {windowInfo && (
                    <div className="investigation-kpi-pill text-mono">
                      <span>Window:</span>
                      <span>
                        {formatUtcTimestamp(windowInfo.window_start_utc)} →{' '}
                        {formatUtcTimestamp(windowInfo.window_end_utc)}
                      </span>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {/* Structured 5-Category Investigation Summary */}
          <div className="investigation-subpanel">
            <div className="investigation-subpanel-head">
              <h3 className="investigation-subpanel-title">Structured Investigation Summary</h3>
              <span className="text-dim" style={{ fontSize: '0.75rem' }}>
                Advisory guidance separated by evidence confidence
              </span>
            </div>
            <div className="investigation-summary-grid">
              {SUMMARY_CATEGORIES.map((cat) => {
                const rawItems = invSummary && Array.isArray(invSummary[cat.key])
                  ? invSummary[cat.key]
                  : []
                const items = rawItems.filter(
                  (entry) => typeof entry === 'string' && entry.trim().length > 0
                )
                return (
                  <section
                    key={cat.key}
                    className={`investigation-summary-card ${cat.accentClass}`}
                    aria-label={cat.title}
                  >
                    <div className="investigation-summary-card-head">
                      <h4 className="investigation-summary-card-title">{cat.title}</h4>
                      <span className="badge badge-muted">{items.length}</span>
                    </div>
                    <p className="investigation-summary-card-sub">{cat.subtitle}</p>
                    {items.length === 0 ? (
                      <p className="investigation-empty-inline">{cat.emptyText}</p>
                    ) : (
                      <ul className="investigation-bullet-list">
                        {items.map((item, idx) => (
                          <li key={`${cat.key}-${idx}`}>{item}</li>
                        ))}
                      </ul>
                    )}
                  </section>
                )
              })}
            </div>
          </div>

          {/* Cross-Service Activity */}
          <div className="investigation-subpanel">
            <div className="investigation-subpanel-head">
              <h3 className="investigation-subpanel-title">Cross-Service Activity</h3>
              <span className="badge badge-muted">{crossServiceActivity.length} services</span>
            </div>

            {crossServiceActivity.length === 0 ? (
              <div className="investigation-empty-box">
                <p>
                  {serviceAttrAvailable
                    ? 'No service-level telemetry was attributed within this investigation scope.'
                    : 'Cross-service attribution is unavailable in the current storage mode.'}
                </p>
              </div>
            ) : (
              <div className="data-table-wrapper">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">Service</th>
                      <th scope="col">Evidence Basis</th>
                      <th scope="col">Incidents</th>
                      <th scope="col">Trace Logs</th>
                      <th scope="col">Correlated Logs</th>
                      <th scope="col">Sample Paths</th>
                    </tr>
                  </thead>
                  <tbody>
                    {crossServiceActivity.map((svc, idx) => {
                      const isDeterministic = svc?.attribution_type === 'deterministic'
                      const samplePaths = Array.isArray(svc?.sample_paths) ? svc.sample_paths : []
                      return (
                        <tr
                          key={svc?.service || `svc-${idx}`}
                          className="investigation-static-row"
                        >
                          <td>
                            <div className="flex-center gap-xs" style={{ flexWrap: 'wrap' }}>
                              <span className="text-mono" style={{ fontWeight: 600 }}>
                                {svc?.service || '—'}
                              </span>
                              {svc?.is_target_service && (
                                <span className="badge badge-info">Target Scope</span>
                              )}
                            </div>
                          </td>
                          <td>
                            <span
                              className={`badge ${isDeterministic ? 'badge-success' : 'badge-warning'}`}
                            >
                              {isDeterministic ? 'Observed Trace / Link' : 'Heuristic Service'}
                            </span>
                          </td>
                          <td className="text-mono" style={{ fontSize: '0.78rem' }}>
                            {formatCount(svc?.incident_count)}{' '}
                            <span className="text-dim">
                              ({formatCount(svc?.deterministic_incident_count)} det /{' '}
                              {formatCount(svc?.heuristic_incident_count)} heur)
                            </span>
                          </td>
                          <td className="text-mono">{formatCount(svc?.trace_log_count)}</td>
                          <td className="text-mono">{formatCount(svc?.correlated_log_count)}</td>
                          <td>
                            {samplePaths.length === 0 ? (
                              <span className="text-dim">—</span>
                            ) : (
                              <div className="investigation-chip-list">
                                {samplePaths.map((ep) => {
                                  const cleanEp = sanitizePivotEndpoint(ep)
                                  if (typeof onPivotToLogs === 'function' && cleanEp) {
                                    return (
                                      <button
                                        key={ep}
                                        type="button"
                                        className="investigation-link-btn text-mono"
                                        onClick={() =>
                                          onPivotToLogs({
                                            endpoint: cleanEp,
                                            timestamp_utc: target?.timestamp_utc,
                                            window_seconds: 30,
                                          })
                                        }
                                        title={`Inspect logs for ${cleanEp}`}
                                      >
                                        {ep}
                                      </button>
                                    )
                                  }
                                  return (
                                    <span key={ep} className="investigation-path-chip text-mono">
                                      {ep}
                                    </span>
                                  )
                                })}
                              </div>
                            )}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Related Incidents */}
          <div className="investigation-subpanel">
            <div className="investigation-subpanel-head">
              <h3 className="investigation-subpanel-title">Related Incidents</h3>
              <span className="badge badge-muted">
                {relatedIncidents.length} shown
                {summaryStats &&
                typeof summaryStats.total_related_incidents === 'number' &&
                summaryStats.total_related_incidents > relatedIncidents.length
                  ? ` of ${formatCount(summaryStats.total_related_incidents)}`
                  : ''}
              </span>
            </div>

            {relatedIncidents.length === 0 ? (
              <div className="investigation-empty-box">
                <p>No related incidents matched within the selected investigation window.</p>
              </div>
            ) : (
              <div className="data-table-wrapper">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">Incident</th>
                      <th scope="col">Classification</th>
                      <th scope="col">Score</th>
                      <th scope="col">Endpoint &amp; HTTP</th>
                      <th scope="col">Severity / Status</th>
                      <th scope="col">Signals</th>
                      <th scope="col">Timestamp (UTC)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {relatedIncidents.map((rel, idx) => {
                      const isHeuristic = rel?.is_heuristic !== false
                      const signals = Array.isArray(rel?.shared_signals) ? rel.shared_signals : []
                      const relId = normalizeIncidentIdProp(rel?.incident_id)
                      const clickable = canInspectRelated && isValidIncidentId(relId)
                      return (
                        <tr
                          key={relId || `rel-${idx}`}
                          className="investigation-static-row"
                        >
                          <td>
                            {clickable ? (
                              <button
                                type="button"
                                className="investigation-link-btn text-mono"
                                onClick={() => handleSelectRelated(relId)}
                                aria-label={`Inspect related incident ${relId}`}
                              >
                                {relId} →
                              </button>
                            ) : (
                              <span className="text-mono" style={{ fontWeight: 600 }}>
                                {relId || '—'}
                              </span>
                            )}
                          </td>
                          <td>
                            <div className="investigation-cell-stack">
                              <span
                                className={`badge ${isHeuristic ? 'badge-warning' : 'badge-success'}`}
                              >
                                {isHeuristic ? 'Heuristic Lead' : 'Deterministic Match'}
                              </span>
                              <span className="text-dim" style={{ fontSize: '0.73rem' }}>
                                {rel?.confidence_label || rel?.relationship_type || '—'}
                              </span>
                            </div>
                          </td>
                          <td className="text-mono">
                            {formatFiniteNumber(rel?.correlation_score, 2)}
                          </td>
                          <td>
                            <div className="investigation-cell-stack">
                              <span className="text-mono" style={{ color: 'var(--color-info)' }}>
                                {rel?.path || '—'}
                              </span>
                              <span className="text-dim" style={{ fontSize: '0.73rem' }}>
                                HTTP {rel?.status_code ?? '—'} · {rel?.primary_feature || '—'}
                              </span>
                            </div>
                          </td>
                          <td>
                            <div className="flex-center gap-xs" style={{ flexWrap: 'wrap' }}>
                              <span className={`badge ${getSeverityBadgeClass(rel?.severity)}`}>
                                {rel?.severity || '—'}
                              </span>
                              <span className={`badge ${getIncidentStatusBadgeClass(rel?.status)}`}>
                                {rel?.status || '—'}
                              </span>
                            </div>
                          </td>
                          <td>
                            {signals.length === 0 ? (
                              <span className="text-dim">—</span>
                            ) : (
                              <div className="investigation-chip-list">
                                {signals.map((sig) => (
                                  <span key={sig} className="investigation-path-chip text-mono">
                                    {sig}
                                  </span>
                                ))}
                              </div>
                            )}
                          </td>
                          <td
                            className="text-mono text-muted"
                            style={{ fontSize: '0.75rem', whiteSpace: 'nowrap' }}
                          >
                            {formatUtcTimestamp(rel?.timestamp_utc)}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Chronological Investigation Timeline */}
          <div className="investigation-subpanel">
            <div className="investigation-subpanel-head">
              <h3 className="investigation-subpanel-title">Chronological Timeline</h3>
              <span className="badge badge-muted">{timeline.length} entries</span>
            </div>

            {timeline.length === 0 ? (
              <div className="investigation-empty-box">
                <p>No timeline events were returned within the selected bounds.</p>
              </div>
            ) : (
              <ol className="investigation-timeline-list">
                {timeline.map((entry, idx) => {
                  const srcMeta = getTimelineSourceMeta(entry?.source_type)
                  const entryId = normalizeIncidentIdProp(entry?.item_id)
                  const isClickableSibling =
                    canInspectRelated &&
                    entry?.source_type === 'related_incident' &&
                    isValidIncidentId(entryId)
                  return (
                    <li
                      key={`${entry?.source_type || 'evt'}-${entryId || idx}-${idx}`}
                      className="investigation-timeline-item"
                    >
                      <div className="investigation-timeline-meta">
                        <span className="text-mono investigation-timeline-time">
                          {formatUtcTimestamp(entry?.timestamp_utc)}
                        </span>
                        <span className={`badge ${srcMeta.badgeClass}`}>{srcMeta.label}</span>
                        {entry?.correlation_type && (
                          <span
                            className={`badge ${entry?.is_heuristic === false ? 'badge-success' : 'badge-warning'}`}
                          >
                            {entry.correlation_type}
                          </span>
                        )}
                        {entry?.service && (
                          <span className="badge badge-info text-mono">{entry.service}</span>
                        )}
                        {entry?.path && (
                          <span className="investigation-path-chip text-mono">{entry.path}</span>
                        )}
                        {typeof entry?.status_code === 'number' && entry.status_code > 0 && (
                          <span className={`badge ${getHttpStatusBadgeClass(entry.status_code)}`}>
                            HTTP {entry.status_code}
                          </span>
                        )}
                        {isClickableSibling ? (
                          <button
                            type="button"
                            className="investigation-link-btn text-mono"
                            onClick={() => handleSelectRelated(entryId)}
                            aria-label={`Inspect related incident ${entryId}`}
                          >
                            {entryId} →
                          </button>
                        ) : entryId ? (
                          <span className="text-dim text-mono" style={{ fontSize: '0.73rem' }}>
                            {entryId}
                          </span>
                        ) : null}
                      </div>
                      <div className="investigation-timeline-summary">
                        {entry?.summary || 'No event description available.'}
                      </div>
                    </li>
                  )
                })}
              </ol>
            )}
          </div>
        </div>
      )}
    </section>
  )
}
