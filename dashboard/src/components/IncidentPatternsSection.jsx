import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { fetchIncidentPatterns, parseApiError } from '../api/client'

const WINDOW_DAYS_OPTIONS = Object.freeze([7, 14, 30, 90])
const PATTERN_LIMIT_OPTIONS = Object.freeze([5, 10, 20, 50])
const MIN_OCCURRENCE_OPTIONS = Object.freeze([2, 3, 5, 10])

const SEVERITY_ORDER = Object.freeze(['Critical', 'High', 'Medium', 'Low'])
const STATUS_ORDER = Object.freeze(['Open', 'Acknowledged', 'Resolved'])

const DEFAULT_WINDOW_DAYS = 7
const DEFAULT_LIMIT = 10
const DEFAULT_MIN_OCCURRENCES = 2
const MAX_SUPPORTING_EVIDENCE = 5
const EMPTY_ARRAY = Object.freeze([])
const EMPTY_OBJECT = Object.freeze({})

function toFiniteNumber(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

function formatCount(value) {
  const num = toFiniteNumber(value)
  return num === null ? '\u2014' : num.toLocaleString('en-US')
}

function formatDurationSeconds(seconds) {
  const num = toFiniteNumber(seconds)
  if (num === null || num < 0) return '\u2014'
  if (num > 0 && num < 1) return '< 1s'

  const rounded = Math.round(num)
  if (rounded < 60) return `${rounded}s`

  const totalMinutes = Math.floor(rounded / 60)
  const remSeconds = rounded % 60
  if (totalMinutes < 60) {
    return remSeconds > 0 ? `${totalMinutes}m ${remSeconds}s` : `${totalMinutes}m`
  }

  const totalHours = Math.floor(totalMinutes / 60)
  const remMinutes = totalMinutes % 60
  if (totalHours < 24) {
    return remMinutes > 0 ? `${totalHours}h ${remMinutes}m` : `${totalHours}h`
  }

  const days = Math.floor(totalHours / 24)
  const remHours = totalHours % 24
  return remHours > 0 ? `${days}d ${remHours}h` : `${days}d`
}

function formatUtcTimestamp(ts) {
  if (!ts) return '\u2014'
  try {
    const d = new Date(ts)
    if (Number.isNaN(d.getTime())) return String(ts)
    return d.toLocaleString('en-US', {
      timeZone: 'UTC',
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    }) + ' UTC'
  } catch {
    return String(ts)
  }
}

function formatErrorRatio(ratio) {
  const num = toFiniteNumber(ratio)
  if (num === null) return null
  return `${num.toFixed(2)}x`
}

function getComparisonDisplay(comparison) {
  if (!comparison || typeof comparison !== 'object') {
    return {
      isMeasurable: false,
      badgeClass: 'badge-muted',
      headline: 'Unavailable',
      subtext: 'Period comparison metadata unavailable.',
      explanation: '',
    }
  }

  const cur = toFiniteNumber(comparison.current_count)
  const prev = toFiniteNumber(comparison.previous_count)
  const deltaPct = toFiniteNumber(comparison.delta_pct)
  const deltaCount = toFiniteNumber(comparison.delta_count)
  const insufficient = Boolean(comparison.insufficient_history)
  const available = comparison.comparison_available === true
  const lowBaseline = Boolean(comparison.low_baseline_volume)
  const explanation = typeof comparison.explanation === 'string' ? comparison.explanation : ''

  // Never show misleading percentage changes when baseline is missing, zero, or unreliable
  if (!available || insufficient || deltaPct === null || prev === null || prev <= 0) {
    return {
      isMeasurable: false,
      badgeClass: 'badge-warning',
      headline: 'Insufficient baseline',
      subtext:
        cur !== null && prev !== null
          ? `${formatCount(cur)} vs ${formatCount(prev)} prev`
          : 'Baseline unmeasured',
      explanation,
    }
  }

  const sign = deltaPct > 0 ? '+' : ''
  const deltaCountPrefix = deltaCount !== null && deltaCount > 0 ? '+' : ''
  let badgeClass = 'badge-info'
  if (comparison.direction === 'increasing') badgeClass = 'badge-danger'
  else if (comparison.direction === 'decreasing') badgeClass = 'badge-success'

  return {
    isMeasurable: true,
    lowBaseline,
    badgeClass,
    headline: `${sign}${deltaPct.toFixed(1)}%`,
    subtext: `${formatCount(cur)} vs ${formatCount(prev)} prev (${deltaCountPrefix}${formatCount(deltaCount)})`,
    explanation,
  }
}

function SeverityPill({ severity }) {
  if (!severity) return <span className="badge badge-muted">&mdash;</span>
  if (severity === 'Critical' || severity === 'High') {
    return <span className="badge badge-danger">{severity}</span>
  }
  if (severity === 'Medium') return <span className="badge badge-warning">{severity}</span>
  if (severity === 'Low') return <span className="badge badge-info">{severity}</span>
  return <span className="badge badge-muted">{severity}</span>
}

function LifecyclePill({ status }) {
  if (!status) return <span className="badge badge-muted">&mdash;</span>
  if (status === 'Open') return <span className="badge badge-danger">{status}</span>
  if (status === 'Acknowledged') return <span className="badge badge-warning">{status}</span>
  if (status === 'Resolved') return <span className="badge badge-success">{status}</span>
  return <span className="badge badge-muted">{status}</span>
}

function StatusGroupBadge({ statusGroup }) {
  if (!statusGroup) return <span className="badge badge-muted">&mdash;</span>
  if (statusGroup === '5xx' || statusGroup === 'connection_error') {
    return <span className="badge badge-danger text-mono">{statusGroup}</span>
  }
  if (statusGroup === '4xx') {
    return <span className="badge badge-warning text-mono">{statusGroup}</span>
  }
  return <span className="badge badge-info text-mono">{statusGroup}</span>
}

function buildRequestSignature({ windowDays, limit, minOccurrences, filterParams, endpointPath }) {
  return JSON.stringify({
    window_days: windowDays,
    limit,
    min_occurrences: minOccurrences,
    status: filterParams?.status || '',
    severity: filterParams?.severity || '',
    path: endpointPath || '',
    start_time: filterParams?.start_time || '',
    end_time: filterParams?.end_time || '',
    q: filterParams?.q || '',
  })
}

export default function IncidentPatternsSection({ filterParams = {}, endpointPath = '' }) {
  const [windowDays, setWindowDays] = useState(DEFAULT_WINDOW_DAYS)
  const [limit, setLimit] = useState(DEFAULT_LIMIT)
  const [minOccurrences, setMinOccurrences] = useState(DEFAULT_MIN_OCCURRENCES)

  const [hasLoadedOnce, setHasLoadedOnce] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const [data, setData] = useState(null)
  const [loadedRequestKey, setLoadedRequestKey] = useState('')
  const [expandedPatternIds, setExpandedPatternIds] = useState({})

  const mountedRef = useRef(false)
  const controllerRef = useRef(null)
  const requestGenRef = useRef(0)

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

  const currentRequestKey = useMemo(
    () =>
      buildRequestSignature({
        windowDays,
        limit,
        minOccurrences,
        filterParams,
        endpointPath,
      }),
    [windowDays, limit, minOccurrences, filterParams, endpointPath]
  )

  const handleLoadPatterns = useCallback(async () => {
    if (!mountedRef.current) return

    if (controllerRef.current) {
      controllerRef.current.abort()
      controllerRef.current = null
    }

    const controller = new AbortController()
    controllerRef.current = controller
    const gen = ++requestGenRef.current

    const requestSnapshotKey = buildRequestSignature({
      windowDays,
      limit,
      minOccurrences,
      filterParams,
      endpointPath,
    })

    const apiParams = {
      window_days: windowDays,
      limit,
      min_occurrences: minOccurrences,
      status: filterParams?.status || undefined,
      severity: filterParams?.severity || undefined,
      path: endpointPath || undefined,
      start_time: filterParams?.start_time || undefined,
      end_time: filterParams?.end_time || undefined,
      q: filterParams?.q || undefined,
    }

    setHasLoadedOnce(true)
    setLoading(true)
    setError(null)

    try {
      const response = await fetchIncidentPatterns(apiParams, {
        signal: controller.signal,
      })
      if (
        !mountedRef.current ||
        controller.signal.aborted ||
        requestGenRef.current !== gen
      ) {
        return
      }
      setData(response)
      setError(null)
      setLoadedRequestKey(requestSnapshotKey)
      setExpandedPatternIds({})
    } catch (err) {
      if (
        !mountedRef.current ||
        err?.name === 'AbortError' ||
        controller.signal.aborted ||
        requestGenRef.current !== gen
      ) {
        return
      }
      const message = err?.status
        ? err.message
        : await parseApiError(err, 'Failed to load historical incident patterns.')
      if (!mountedRef.current || requestGenRef.current !== gen) {
        return
      }
      setError(message)
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null
      }
      if (mountedRef.current && requestGenRef.current === gen) {
        setLoading(false)
      }
    }
  }, [windowDays, limit, minOccurrences, filterParams, endpointPath])

  const handleToggleEvidence = (patternId) => {
    setExpandedPatternIds((prev) => ({
      ...prev,
      [patternId]: !prev[patternId],
    }))
  }

  const patterns = useMemo(
    () => (Array.isArray(data?.patterns) ? data.patterns : EMPTY_ARRAY),
    [data]
  )
  const servicePatterns = useMemo(
    () => (Array.isArray(data?.service_patterns) ? data.service_patterns : EMPTY_ARRAY),
    [data]
  )
  const featureDrivers = useMemo(
    () => (Array.isArray(data?.feature_drivers) ? data.feature_drivers : EMPTY_ARRAY),
    [data]
  )
  const summary = useMemo(() => data?.summary || EMPTY_OBJECT, [data])
  const windowInfo = data?.window || EMPTY_OBJECT
  const paramsUsed = useMemo(() => data?.parameters || EMPTY_OBJECT, [data])
  const storageMode = data?.storage_mode || null
  const partialCoverage = Boolean(data?.partial_coverage)
  const fallbackCapacity = toFiniteNumber(data?.fallback_capacity)
  const serviceAttributionAvailable = data?.service_attribution_available === true
  const globalComparison = getComparisonDisplay(data?.period_comparison)
  const hasStaleParams = Boolean(data && loadedRequestKey && loadedRequestKey !== currentRequestKey)

  const partialReasons = useMemo(() => {
    if (!data) return []
    const reasons = []
    if (storageMode === 'memory_fallback') {
      reasons.push(
        `Memory fallback active (retains up to ${formatCount(fallbackCapacity ?? 100)} incidents without persisted cross-service links or complete historical baselines).`
      )
    }
    const sampled = toFiniteNumber(summary.sampled_incidents)
    const totalMatch = toFiniteNumber(summary.total_matching_incidents)
    const sampleLimit = toFiniteNumber(paramsUsed.sample_limit)
    if (sampled !== null && totalMatch !== null && totalMatch > sampled) {
      reasons.push(
        `Evaluated newest ${formatCount(sampled)} of ${formatCount(totalMatch)} matching incidents (sample limit: ${formatCount(sampleLimit ?? 2000)}).`
      )
    }
    const baselineLimit = toFiniteNumber(paramsUsed.baseline_scan_limit)
    const hasPartialPatternCmp = patterns.some(
      (p) => p?.period_comparison?.insufficient_history && (p?.period_comparison?.previous_count ?? 0) > 0
    )
    if (hasPartialPatternCmp && baselineLimit !== null) {
      reasons.push(
        `At least one pattern baseline exceeded the ${formatCount(baselineLimit)}-incident preceding scan cap.`
      )
    }
    if (reasons.length === 0 && partialCoverage) {
      reasons.push('Backend reported partial coverage for the requested window.')
    }
    return reasons
  }, [data, storageMode, fallbackCapacity, summary, paramsUsed, patterns, partialCoverage])

  const activeScopeBadges = useMemo(() => {
    const items = []
    if (filterParams?.status) items.push(`Status: ${filterParams.status}`)
    if (filterParams?.severity) items.push(`Severity: ${filterParams.severity}`)
    if (endpointPath) items.push(`Path: ${endpointPath}`)
    if (filterParams?.q) items.push(`q: ${filterParams.q}`)
    return items
  }, [filterParams, endpointPath])

  return (
    <section className="patterns-section mb-lg" aria-label="Historical incident patterns">
      <div className="flex-between mb-md" style={{ flexWrap: 'wrap', gap: 'var(--spacing-sm)' }}>
        <div className="flex-center gap-sm" style={{ flexWrap: 'wrap' }}>
          <div
            className="section-title"
            style={{ marginBottom: 0, paddingBottom: 0, borderBottom: 'none' }}
          >
            Historical Incident Patterns
          </div>
          <span className="badge badge-muted">On-demand</span>
          {storageMode && (
            <span
              className={`badge ${
                storageMode === 'memory_fallback' ? 'badge-warning' : 'badge-info'
              }`}
            >
              Storage: {storageMode}
            </span>
          )}
          {partialCoverage && (
            <span className="badge badge-warning">Partial Coverage</span>
          )}
          {hasStaleParams && !loading && (
            <span className="badge badge-warning">
              Parameters changed &mdash; click Refresh Patterns
            </span>
          )}
          {loading && data && (
            <span className="badge badge-info" role="status">
              Refreshing patterns&hellip;
            </span>
          )}
        </div>

        <div className="patterns-controls">
          <div className="patterns-control-item">
            <label htmlFor="patterns-window-days" className="patterns-control-label">
              Window
            </label>
            <select
              id="patterns-window-days"
              className="patterns-select"
              value={windowDays}
              disabled={loading}
              onChange={(e) => setWindowDays(Number(e.target.value))}
            >
              {WINDOW_DAYS_OPTIONS.map((days) => (
                <option key={days} value={days}>
                  {days} days
                </option>
              ))}
            </select>
          </div>

          <div className="patterns-control-item">
            <label htmlFor="patterns-limit" className="patterns-control-label">
              Max patterns
            </label>
            <select
              id="patterns-limit"
              className="patterns-select"
              value={limit}
              disabled={loading}
              onChange={(e) => setLimit(Number(e.target.value))}
            >
              {PATTERN_LIMIT_OPTIONS.map((opt) => (
                <option key={opt} value={opt}>
                  {opt}
                </option>
              ))}
            </select>
          </div>

          <div className="patterns-control-item">
            <label htmlFor="patterns-min-occurrences" className="patterns-control-label">
              Min occurrences
            </label>
            <select
              id="patterns-min-occurrences"
              className="patterns-select"
              value={minOccurrences}
              disabled={loading}
              onChange={(e) => setMinOccurrences(Number(e.target.value))}
            >
              {MIN_OCCURRENCE_OPTIONS.map((opt) => (
                <option key={opt} value={opt}>
                  {opt}+
                </option>
              ))}
            </select>
          </div>

          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={handleLoadPatterns}
            disabled={loading}
            aria-label={hasLoadedOnce ? 'Refresh historical incident patterns' : 'Load historical incident patterns'}
          >
            {loading
              ? 'Loading\u2026'
              : hasLoadedOnce
                ? 'Refresh Patterns'
                : 'Load Patterns'}
          </button>
        </div>
      </div>

      {activeScopeBadges.length > 0 && (
        <div className="flex-center gap-xs mb-md" style={{ flexWrap: 'wrap' }}>
          <span className="text-muted" style={{ fontSize: '0.76rem' }}>
            Active page filter scope:
          </span>
          {activeScopeBadges.map((label) => (
            <span key={label} className="badge badge-accent text-mono">
              {label}
            </span>
          ))}
        </div>
      )}

      {/* Initial Idle State */}
      {!hasLoadedOnce && !loading && !error && (
        <div className="card patterns-idle-card">
          <div className="flex-between" style={{ flexWrap: 'wrap', gap: 'var(--spacing-md)' }}>
            <div style={{ maxWidth: 680 }}>
              <div style={{ fontWeight: 600, marginBottom: 4 }}>
                On-Demand Recurring Pattern Analysis
              </div>
              <p className="text-muted" style={{ fontSize: '0.84rem', margin: 0, lineHeight: 1.5 }}>
                Cluster historical incidents by deterministic{' '}
                <code className="text-mono">(path, status_group, primary_feature)</code>{' '}
                signatures, inspect recurrence intervals, compare against the preceding period,
                and review attributed services and feature drivers without automatic background polling.
              </p>
            </div>
            <button
              type="button"
              className="btn btn-primary"
              onClick={handleLoadPatterns}
            >
              Load Patterns
            </button>
          </div>
        </div>
      )}

      {/* Error State with Retry */}
      {error && (
        <div className="error-banner mb-md" role="alert">
          <div className="flex-between" style={{ width: '100%', flexWrap: 'wrap', gap: 'var(--spacing-sm)' }}>
            <span>&#9888; Failed to load incident patterns: {error}</span>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={handleLoadPatterns}
              disabled={loading}
            >
              Retry
            </button>
          </div>
        </div>
      )}

      {/* Initial Loading State */}
      {loading && !data && (
        <div className="card mb-md">
          <div className="loading-state" role="status">
            <div className="spinner" />
            <span>Analyzing historical incident patterns&hellip;</span>
          </div>
        </div>
      )}

      {data && (
        <>
          {/* Partial Coverage / Fallback Disclosure */}
          {partialReasons.length > 0 && (
            <div className="warning-banner mb-md" role="status">
              <div>
                <strong>Partial coverage disclosure:</strong>{' '}
                {partialReasons.join(' ')}
              </div>
            </div>
          )}

          {/* Advisory Disclaimer & Window Summary */}
          <div className="disclaimer-box mb-md" role="note">
            <div>
              <strong>Advisory guidance:</strong>{' '}
              {data.advisory_disclaimer ||
                'Statistical signals and temporal correlations are investigation leads, not proven causal root causes.'}
            </div>
            {windowInfo.current_start_utc && windowInfo.current_end_utc && (
              <div className="text-muted text-mono" style={{ fontSize: '0.75rem', marginTop: 4 }}>
                Current UTC window: {formatUtcTimestamp(windowInfo.current_start_utc)} &rarr;{' '}
                {formatUtcTimestamp(windowInfo.current_end_utc)}
                {windowInfo.previous_start_utc && windowInfo.previous_end_utc && (
                  <>
                    {' '}| Preceding baseline: {formatUtcTimestamp(windowInfo.previous_start_utc)} &rarr;{' '}
                    {formatUtcTimestamp(windowInfo.previous_end_utc)}
                  </>
                )}
              </div>
            )}
          </div>

          {/* Global Overview KPIs */}
          <div className="kpi-grid mb-lg">
            <div className="metric-card">
              <div className="metric-label">Matching Incidents</div>
              <div className="metric-value text-mono">
                {formatCount(summary.total_matching_incidents)}
              </div>
              <div className="metric-label">
                Sampled: {formatCount(summary.sampled_incidents)}
              </div>
            </div>

            <div className="metric-card">
              <div className="metric-label">Recurring Patterns</div>
              <div className="metric-value text-mono">
                {formatCount(summary.total_recurring_patterns)}
              </div>
              <div className="metric-label">
                Showing {formatCount(summary.returned_patterns)} of {formatCount(summary.total_signatures)} signatures
              </div>
            </div>

            <div className="metric-card">
              <div className="metric-label">Period Comparison</div>
              <div className="mt-sm" style={{ marginTop: 6, marginBottom: 4 }}>
                <span
                  className={`badge ${globalComparison.badgeClass}`}
                  title={globalComparison.explanation || undefined}
                >
                  {globalComparison.headline}
                </span>
                {globalComparison.isMeasurable && globalComparison.lowBaseline && (
                  <span
                    className="badge badge-warning"
                    style={{ marginLeft: 6 }}
                    title={globalComparison.explanation || undefined}
                  >
                    Low baseline
                  </span>
                )}
              </div>
              <div className="metric-label">{globalComparison.subtext}</div>
            </div>

            <div className="metric-card">
              <div className="metric-label">Service Attribution</div>
              {serviceAttributionAvailable ? (
                <>
                  <div className="metric-value text-mono" style={{ fontSize: '1.35rem' }}>
                    {formatCount(
                      (summary.deterministic_attributed_incidents ?? 0) +
                        (summary.heuristic_only_attributed_incidents ?? 0)
                    )}
                  </div>
                  <div className="metric-label">
                    {formatCount(summary.deterministic_attributed_incidents)} det &middot;{' '}
                    {formatCount(summary.heuristic_only_attributed_incidents)} heur &middot;{' '}
                    {formatCount(summary.unattributed_service_incidents)} unattributed
                  </div>
                </>
              ) : (
                <>
                  <div className="analytics-ttr-value analytics-ttr-value--unavailable">
                    Unavailable
                  </div>
                  <div className="metric-label">
                    {formatCount(summary.unattributed_service_incidents)} unattributed (fallback)
                  </div>
                </>
              )}
            </div>
          </div>

          {/* Empty Patterns State */}
          {patterns.length === 0 ? (
            <div className="card mb-lg">
              <div className="empty-state">
                <div className="empty-icon" aria-hidden="true">&#128269;</div>
                <p>
                  No recurring incident patterns met the minimum occurrence threshold (
                  {paramsUsed.min_occurrences ?? minOccurrences}+) in this {windowInfo.window_days ?? windowDays}-day UTC window.
                  {(summary.total_signatures ?? 0) > 0 &&
                    ` (${formatCount(summary.total_signatures)} unique signature(s) observed below the threshold.)`}
                </p>
              </div>
            </div>
          ) : (
            <div className="card analytics-card mb-lg">
              <div className="analytics-card-head">
                <div>
                  <h3 className="card-title analytics-card-title">
                    Recurring Incident Signatures
                  </h3>
                  <p className="analytics-card-subtitle">
                    Grouped deterministically by endpoint path, HTTP status group, and primary contributing feature
                  </p>
                </div>
                <span className="badge badge-muted text-mono">
                  Showing {formatCount(patterns.length)} pattern(s)
                </span>
              </div>

              <div className="data-table-wrapper">
                <table className="data-table patterns-table">
                  <thead>
                    <tr>
                      <th>Pattern / Signature</th>
                      <th className="analytics-num-col">Occurrences</th>
                      <th>Recurrence &amp; Window (UTC)</th>
                      <th className="analytics-num-col">Avg Ratio</th>
                      <th>Lifecycle &amp; Severity</th>
                      <th>Period Comparison</th>
                      <th>Service Attribution</th>
                      <th>Evidence</th>
                    </tr>
                  </thead>
                  <tbody>
                    {patterns.map((pat) => {
                      const pid = pat.pattern_id || 'UNKNOWN'
                      const sig = pat.signature || {}
                      const isExpanded = Boolean(expandedPatternIds[pid])
                      const cmpDisplay = getComparisonDisplay(pat.period_comparison)
                      const ratioLabel = formatErrorRatio(pat.avg_error_ratio)
                      const sevCounts = pat.severity_counts || {}
                      const stCounts = pat.status_counts || {}
                      const svcAttr = pat.service_attribution || {}
                      const attributedServices = Array.isArray(svcAttr.attributed_services)
                        ? svcAttr.attributed_services
                        : []
                      const unattributedCnt = toFiniteNumber(svcAttr.unattributed_incidents) ?? 0
                      const supportingIncidents = Array.isArray(pat.supporting_incidents)
                        ? pat.supporting_incidents.slice(0, MAX_SUPPORTING_EVIDENCE)
                        : []

                      return (
                        <Fragment key={pid}>
                          <tr className="patterns-row">
                            <td>
                              <div className="text-mono patterns-id">{pid}</div>
                              <div className="text-mono patterns-path" title={sig.path || 'unknown'}>
                                {sig.path || 'unknown'}
                              </div>
                              <div className="flex-center gap-xs mt-sm" style={{ flexWrap: 'wrap', marginTop: 4 }}>
                                <StatusGroupBadge statusGroup={sig.status_group} />
                                <span className="badge badge-accent text-mono">
                                  {sig.primary_feature || 'unknown'}
                                </span>
                              </div>
                            </td>

                            <td className="analytics-num-col">
                              <div className="text-mono" style={{ fontWeight: 700, fontSize: '1rem' }}>
                                {formatCount(pat.occurrence_count)}
                              </div>
                              {Array.isArray(pat.status_codes) && pat.status_codes.length > 0 && (
                                <div className="text-muted text-mono" style={{ fontSize: '0.72rem' }}>
                                  HTTP {pat.status_codes.join(', ')}
                                </div>
                              )}
                            </td>

                            <td className="patterns-window-cell">
                              <div style={{ fontSize: '0.78rem' }}>
                                <span className="text-muted">Avg interval:</span>{' '}
                                <span className="text-mono">
                                  {pat.avg_recurrence_seconds !== null &&
                                  pat.avg_recurrence_seconds !== undefined
                                    ? formatDurationSeconds(pat.avg_recurrence_seconds)
                                    : '\u2014'}
                                </span>
                              </div>
                              <div className="text-muted text-mono" style={{ fontSize: '0.72rem', marginTop: 3 }}>
                                First: {formatUtcTimestamp(pat.first_seen_utc)}
                              </div>
                              <div className="text-muted text-mono" style={{ fontSize: '0.72rem' }}>
                                Last: {formatUtcTimestamp(pat.last_seen_utc)}
                              </div>
                            </td>

                            <td className="analytics-num-col">
                              {ratioLabel ? (
                                <span className="text-mono" style={{ fontWeight: 600 }}>
                                  {ratioLabel}
                                </span>
                              ) : (
                                <span className="badge badge-muted">Unavailable</span>
                              )}
                            </td>

                            <td>
                              <div className="patterns-breakdown-group">
                                {STATUS_ORDER.map((stName) => {
                                  const cnt = toFiniteNumber(stCounts[stName]) ?? 0
                                  if (cnt === 0) return null
                                  return (
                                    <span key={stName} className="patterns-count-chip text-mono">
                                      {stName}: {cnt}
                                    </span>
                                  )
                                })}
                              </div>
                              <div className="patterns-breakdown-group" style={{ marginTop: 4 }}>
                                {SEVERITY_ORDER.map((sevName) => {
                                  const cnt = toFiniteNumber(sevCounts[sevName]) ?? 0
                                  if (cnt === 0) return null
                                  return (
                                    <span key={sevName} className="patterns-count-chip text-mono">
                                      {sevName}: {cnt}
                                    </span>
                                  )
                                })}
                              </div>
                            </td>

                            <td>
                              <div className="flex-center gap-xs" style={{ flexWrap: 'wrap' }}>
                                <span
                                  className={`badge ${cmpDisplay.badgeClass}`}
                                  title={cmpDisplay.explanation || undefined}
                                >
                                  {cmpDisplay.headline}
                                </span>
                                {cmpDisplay.isMeasurable && cmpDisplay.lowBaseline && (
                                  <span
                                    className="badge badge-warning"
                                    title={cmpDisplay.explanation || undefined}
                                  >
                                    Low baseline
                                  </span>
                                )}
                              </div>
                              <div className="text-muted text-mono" style={{ fontSize: '0.72rem', marginTop: 3 }}>
                                {cmpDisplay.subtext}
                              </div>
                            </td>

                            <td>
                              {!serviceAttributionAvailable ? (
                                <span className="badge badge-muted">Unavailable</span>
                              ) : attributedServices.length === 0 ? (
                                <span className="text-muted" style={{ fontSize: '0.76rem' }}>
                                  Unattributed ({formatCount(unattributedCnt)})
                                </span>
                              ) : (
                                <div className="patterns-svc-list">
                                  {attributedServices.map((svcItem) => (
                                    <div key={svcItem.service} className="patterns-svc-item">
                                      <span className="text-mono" style={{ fontWeight: 600 }}>
                                        {svcItem.service}
                                      </span>{' '}
                                      <span className="text-muted text-mono">
                                        ({formatCount(svcItem.incident_count)}: {formatCount(svcItem.deterministic_count)}d /{' '}
                                        {formatCount(svcItem.heuristic_count)}h)
                                      </span>
                                    </div>
                                  ))}
                                  {unattributedCnt > 0 && (
                                    <div className="text-muted" style={{ fontSize: '0.72rem' }}>
                                      +{formatCount(unattributedCnt)} unattributed
                                    </div>
                                  )}
                                </div>
                              )}
                            </td>

                            <td>
                              <button
                                type="button"
                                className="btn btn-ghost btn-sm"
                                aria-expanded={isExpanded}
                                aria-controls={`pattern-evidence-${pid}`}
                                onClick={() => handleToggleEvidence(pid)}
                              >
                                {isExpanded
                                  ? 'Hide'
                                  : `Evidence (${supportingIncidents.length})`}
                              </button>
                            </td>
                          </tr>

                          {isExpanded && (
                            <tr id={`pattern-evidence-${pid}`} className="patterns-detail-row">
                              <td colSpan={8}>
                                <div className="patterns-evidence-panel">
                                  <div className="flex-between mb-sm" style={{ flexWrap: 'wrap', gap: 'var(--spacing-xs)' }}>
                                    <strong style={{ fontSize: '0.8rem' }}>
                                      Supporting Incident Evidence (newest {supportingIncidents.length}, max {MAX_SUPPORTING_EVIDENCE})
                                    </strong>
                                    {cmpDisplay.explanation && (
                                      <span className="text-muted" style={{ fontSize: '0.75rem' }}>
                                        {cmpDisplay.explanation}
                                      </span>
                                    )}
                                  </div>

                                  {supportingIncidents.length === 0 ? (
                                    <div className="text-muted" style={{ fontSize: '0.8rem' }}>
                                      No supporting incident records returned for this pattern.
                                    </div>
                                  ) : (
                                    <div className="patterns-evidence-grid">
                                      {supportingIncidents.map((ev) => (
                                        <div key={ev.incident_id} className="patterns-evidence-card">
                                          <div className="text-mono" style={{ fontWeight: 600, fontSize: '0.78rem' }}>
                                            {ev.incident_id}
                                          </div>
                                          <div className="flex-center gap-xs" style={{ marginTop: 4, flexWrap: 'wrap' }}>
                                            <SeverityPill severity={ev.severity} />
                                            <LifecyclePill status={ev.status} />
                                          </div>
                                          <div className="text-muted text-mono" style={{ fontSize: '0.72rem', marginTop: 4 }}>
                                            {formatUtcTimestamp(ev.timestamp_utc)}
                                          </div>
                                        </div>
                                      ))}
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
            </div>
          )}

          {/* Feature Drivers & Service Attribution Breakdown */}
          <div className="analytics-panels-grid">
            <div className="card analytics-card">
              <div className="analytics-card-head">
                <div>
                  <h3 className="card-title analytics-card-title">Top Feature Drivers</h3>
                  <p className="analytics-card-subtitle">
                    Primary and top-3 feature frequency across sampled anomalies
                  </p>
                </div>
              </div>

              {featureDrivers.length === 0 ? (
                <div className="empty-state analytics-empty-compact">
                  <p>No feature driver statistics available for the current window.</p>
                </div>
              ) : (
                <div className="data-table-wrapper">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Feature</th>
                        <th className="analytics-num-col">Primary (#1)</th>
                        <th className="analytics-num-col">Top 3</th>
                        <th className="analytics-num-col">Open</th>
                        <th className="analytics-num-col">Crit/High</th>
                      </tr>
                    </thead>
                    <tbody>
                      {featureDrivers.map((drv) => (
                        <tr key={drv.feature} className="analytics-endpoint-row">
                          <td className="text-mono" style={{ fontSize: '0.8rem' }}>
                            {drv.feature}
                          </td>
                          <td className="analytics-num-col text-mono">
                            {formatCount(drv.primary_count)}{' '}
                            <span className="text-muted">
                              ({toFiniteNumber(drv.primary_share_pct)?.toFixed(1) ?? '0.0'}%)
                            </span>
                          </td>
                          <td className="analytics-num-col text-mono">
                            {formatCount(drv.top3_count)}{' '}
                            <span className="text-muted">
                              ({toFiniteNumber(drv.top3_share_pct)?.toFixed(1) ?? '0.0'}%)
                            </span>
                          </td>
                          <td className="analytics-num-col text-mono">
                            {formatCount(drv.open_count)}
                          </td>
                          <td className="analytics-num-col text-mono">
                            {formatCount(drv.critical_high_count)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="card analytics-card">
              <div className="analytics-card-head">
                <div>
                  <h3 className="card-title analytics-card-title">Service Pattern Attribution</h3>
                  <p className="analytics-card-subtitle">
                    Deduplicated per-incident service attribution (deterministic vs heuristic links)
                  </p>
                </div>
                <span
                  className={`badge ${
                    serviceAttributionAvailable ? 'badge-info' : 'badge-warning'
                  }`}
                >
                  {serviceAttributionAvailable ? 'Available' : 'Unavailable'}
                </span>
              </div>

              {!serviceAttributionAvailable ? (
                <div className="warning-banner" role="status" style={{ marginBottom: 0 }}>
                  <span>
                    Relational service attribution is unavailable in <code>memory_fallback</code> mode.
                    No service links are fabricated.
                  </span>
                </div>
              ) : servicePatterns.length === 0 ? (
                <div className="empty-state analytics-empty-compact">
                  <p>
                    No linked services recorded for sampled incidents (
                    {formatCount(summary.unattributed_service_incidents)} unattributed).
                  </p>
                </div>
              ) : (
                <div className="data-table-wrapper">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Service</th>
                        <th className="analytics-num-col">Incidents</th>
                        <th className="analytics-num-col">Det / Heur</th>
                        <th className="analytics-num-col">Open</th>
                        <th>Affected Paths</th>
                      </tr>
                    </thead>
                    <tbody>
                      {servicePatterns.map((svc) => (
                        <tr key={svc.service} className="analytics-endpoint-row">
                          <td className="text-mono" style={{ fontWeight: 600, fontSize: '0.8rem' }}>
                            {svc.service}
                          </td>
                          <td className="analytics-num-col text-mono">
                            {formatCount(svc.incident_count)}
                          </td>
                          <td className="analytics-num-col text-mono">
                            {formatCount(svc.deterministic_count)} / {formatCount(svc.heuristic_count)}
                          </td>
                          <td className="analytics-num-col text-mono">
                            {formatCount(svc.open_count)}
                          </td>
                          <td className="text-mono" style={{ fontSize: '0.75rem', color: 'var(--color-info)' }}>
                            {Array.isArray(svc.affected_paths) && svc.affected_paths.length > 0
                              ? svc.affected_paths.join(', ')
                              : '\u2014'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </section>
  )
}
