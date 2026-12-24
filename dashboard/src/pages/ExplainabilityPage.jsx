import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import RefreshBar from '../components/RefreshBar'
import IncidentTriagePanel from '../components/IncidentTriagePanel'
import IncidentLifecyclePanel from '../components/IncidentLifecyclePanel'
import IncidentCorrelatedLogs from '../components/IncidentCorrelatedLogs'
import { fetchIncidentDetail, parseApiError } from '../api/client'
import { sanitizePivotEndpoint } from './LogExplorerPage'
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid,
  Tooltip, ResponsiveContainer, Cell
} from 'recharts'

const FEATURE_DESCRIPTIONS = {
  response_time_ms:   'Raw HTTP response time in milliseconds',
  log_response_time:  'log(1 + response_time_ms) — log-scaled latency',
  status_200:         'Binary: 1 if HTTP 200 OK response',
  status_400:         'Binary: 1 if HTTP 400 Bad Request response',
  status_404:         'Binary: 1 if HTTP 404 Not Found response',
  status_other:       'Binary: 1 if any other HTTP status code',
  endpoint_health:    'Binary: 1 if request path is /health',
  endpoint_products:  'Binary: 1 if request path is /products/',
  endpoint_latency:   'Binary: 1 if request path is /debug/test-latency',
  endpoint_other:     'Binary: 1 if request path is any other endpoint',
  is_connection_error:'Binary: 1 if no status code (connection failure)',
  is_http_error:      'Binary: 1 if HTTP status ≥ 400',
}

const CustomTooltip = ({ active, payload }) => {
  if (!active || !payload?.length) return null
  const d = payload[0].payload
  return (
    <div style={{
      background: 'var(--color-bg-card)', border: '1px solid var(--color-border)',
      borderRadius: 'var(--radius-sm)', padding: '10px 14px', fontSize: '0.78rem', maxWidth: 260,
    }}>
      <div style={{ color: 'var(--color-primary)', fontWeight: 600, marginBottom: 4 }}>
        {d.feature}
      </div>
      <div style={{ color: 'var(--color-text-muted)', marginBottom: 6, lineHeight: 1.4 }}>
        {FEATURE_DESCRIPTIONS[d.feature] ?? '—'}
      </div>
      <div style={{ display: 'flex', justifyContent: 'space-between', gap: 16 }}>
        <span style={{ color: 'var(--color-text-dim)' }}>MSE:</span>
        <span style={{ color: 'var(--color-danger)', fontFamily: 'var(--font-mono)' }}>
          {d.mse?.toFixed(8)}
        </span>
      </div>
      <div style={{ display: 'flex', justifyContent: 'space-between', gap: 16, marginTop: 4 }}>
        <span style={{ color: 'var(--color-text-dim)' }}>Rank:</span>
        <span style={{ color: 'var(--color-warning)' }}>#{d.rank}</span>
      </div>
    </div>
  )
}

function FeatureBarChart({ features }) {
  const data = features.map((f, i) => ({
    feature: f.feature,
    mse: f.reconstruction_error,
    rank: i + 1,
  }))

  const maxMse = Math.max(...data.map(d => d.mse))

  return (
    <ResponsiveContainer width="100%" height={260}>
      <BarChart data={data} layout="vertical" margin={{ left: 10, right: 30, top: 10, bottom: 10 }}>
        <CartesianGrid strokeDasharray="3 3" stroke="var(--color-border-soft)" horizontal={false} />
        <XAxis
          type="number"
          domain={[0, maxMse * 1.15]}
          tick={{ fill: 'var(--color-text-dim)', fontSize: 11 }}
          tickFormatter={v => v.toFixed(4)}
        />
        <YAxis
          type="category"
          dataKey="feature"
          width={160}
          tick={{ fill: 'var(--color-text-muted)', fontSize: 11 }}
        />
        <Tooltip content={<CustomTooltip />} />
        <Bar dataKey="mse" radius={[0, 4, 4, 0]} maxBarSize={28}>
          {data.map((entry, index) => (
            <Cell
              key={`cell-${index}`}
              fill={index === 0 ? '#ef4444' : index === 1 ? '#f97316' : '#f59e0b'}
              fillOpacity={1 - index * 0.08}
            />
          ))}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  )
}

function getIncidentOptionKey(inc, index) {
  return inc?.incident_id || `${inc?.timestamp_utc ?? ''}|${inc?.path ?? ''}|${index}`
}

function formatIncidentDetailError(err) {
  const status = err?.status
  const raw = typeof err?.message === 'string' ? err.message.replace(/[\r\n\t]+/g, ' ').trim() : ''
  const safeMsg = raw.length > 220 ? `${raw.slice(0, 220)}…` : raw

  if (status === 401) {
    return 'Session expired or unauthorized (401). Please sign in again.'
  }
  if (status === 403) {
    return 'Insufficient permissions (403): access to incident details was denied.'
  }
  if (status === 404) {
    return 'Incident was not found or is unavailable in persistent storage (404).'
  }
  if (status === 503) {
    return 'Persistent database is temporarily unavailable (503).'
  }
  if (status === 400) {
    return safeMsg ? `Invalid incident request (400): ${safeMsg}` : 'Invalid incident request (400).'
  }
  if (typeof status === 'number' && status >= 500) {
    return 'Server error retrieving incident details. Please retry.'
  }
  return safeMsg || 'Failed to load incident details.'
}

function IncidentSelector({ incidents, selectedKey, onSelect }) {
  if (!incidents?.length) return null

  return (
    <div style={{ marginBottom: 'var(--spacing-md)' }}>
      <label
        htmlFor="explainability-incident-select"
        style={{ fontSize: '0.8rem', color: 'var(--color-text-muted)', display: 'block', marginBottom: 6 }}
      >
        Select incident to explain:
      </label>
      <select
        id="explainability-incident-select"
        value={selectedKey ?? ''}
        onChange={e => onSelect(e.target.value)}
        style={{
          background: 'var(--color-bg-elevated)',
          border: '1px solid var(--color-border)',
          borderRadius: 'var(--radius-sm)',
          color: 'var(--color-text)',
          padding: '7px 12px',
          fontSize: '0.82rem',
          width: '100%',
          cursor: 'pointer',
        }}
      >
        <option value="" disabled>— Choose an incident —</option>
        {incidents.map((inc, i) => {
          const time = new Date(inc.timestamp_utc).toLocaleTimeString('en-IN', { hour12: false })
          const optionKey = getIncidentOptionKey(inc, i)
          const idPrefix = inc.incident_id ? `${inc.incident_id} · ` : `#${i + 1} · `
          return (
            <option key={optionKey} value={optionKey}>
              {idPrefix}{time} · {inc.path} · Error: {inc.reconstruction_error?.toFixed(6)}
            </option>
          )
        })}
      </select>
    </div>
  )
}

export default function ExplainabilityPage({ data, preSelectedIncident, onPivotToLogs }) {
  const { incidents, incidentsError, loading, lastRefreshed,
          refreshPaused, refreshCount, manualRefresh, togglePause } = data

  const incidentList = useMemo(() => incidents?.incidents ?? [], [incidents])
  const [selectedKey, setSelectedKey] = useState(null)
  const [updatedById, setUpdatedById] = useState({})

  useEffect(() => {
    if (!preSelectedIncident || incidentList.length === 0) return
    const idx = incidentList.findIndex((item) => {
      if (preSelectedIncident.incident_id && item.incident_id) {
        return item.incident_id === preSelectedIncident.incident_id
      }
      return (
        item.timestamp_utc === preSelectedIncident.timestamp_utc &&
        item.path === preSelectedIncident.path
      )
    })
    if (idx >= 0) {
      setSelectedKey(getIncidentOptionKey(incidentList[idx], idx))
    }
  }, [preSelectedIncident, incidentList])

  const matchedIndex = useMemo(() => {
    if (incidentList.length === 0) return -1
    if (selectedKey) {
      const idx = incidentList.findIndex(
        (item, i) => getIncidentOptionKey(item, i) === selectedKey
      )
      if (idx >= 0) return idx
    }
    return 0
  }, [incidentList, selectedKey])

  const baseIncident = matchedIndex >= 0 ? incidentList[matchedIndex] : null
  const localOverride = baseIncident?.incident_id ? updatedById[baseIncident.incident_id] : null

  const incident = useMemo(() => {
    if (!baseIncident) return null
    if (!localOverride) return baseIncident

    const baseTime = baseIncident.updated_at ? Date.parse(baseIncident.updated_at) : NaN
    const localTime = localOverride.updated_at ? Date.parse(localOverride.updated_at) : NaN
    const localIsNewer =
      Number.isNaN(baseTime) ||
      Number.isNaN(localTime) ||
      localTime > baseTime

    return localIsNewer ? { ...baseIncident, ...localOverride } : baseIncident
  }, [baseIncident, localOverride])

  const activeSelectKey = matchedIndex >= 0 ? getIncidentOptionKey(incident, matchedIndex) : ''
  const selectedIncidentId = incident?.incident_id ?? null
  const isNonPersistentIncident =
    incident?.persisted === false || incident?.storage_backend === 'memory_fallback'

  const [incidentDetail, setIncidentDetail] = useState(null)
  const [loadingIncidentDetail, setLoadingIncidentDetail] = useState(false)
  const [incidentDetailError, setIncidentDetailError] = useState(null)
  const [detailRefreshNonce, setDetailRefreshNonce] = useState(0)

  const activeDetailIdRef = useRef(selectedIncidentId)
  activeDetailIdRef.current = selectedIncidentId

  useEffect(() => {
    setIncidentDetail(null)
    setIncidentDetailError(null)
  }, [selectedIncidentId])

  useEffect(() => {
    if (!selectedIncidentId || isNonPersistentIncident) {
      setLoadingIncidentDetail(false)
      if (isNonPersistentIncident) {
        setIncidentDetail(null)
        setIncidentDetailError(null)
      }
      return undefined
    }

    const controller = new AbortController()
    const targetId = selectedIncidentId
    let active = true

    setLoadingIncidentDetail(true)
    setIncidentDetailError(null)

    fetchIncidentDetail(targetId, { signal: controller.signal })
      .then((res) => {
        if (!active || controller.signal.aborted || activeDetailIdRef.current !== targetId) {
          return
        }
        setIncidentDetail(res?.incident ?? null)
        setIncidentDetailError(null)
        setLoadingIncidentDetail(false)
      })
      .catch(async (err) => {
        if (!active || err?.name === 'AbortError' || activeDetailIdRef.current !== targetId) {
          return
        }
        const message = err?.status
          ? formatIncidentDetailError(err)
          : await parseApiError(err, 'Failed to load incident details.')
        if (!active || activeDetailIdRef.current !== targetId) {
          return
        }
        setIncidentDetailError(message)
        setLoadingIncidentDetail(false)
      })

    return () => {
      active = false
      controller.abort()
    }
  }, [selectedIncidentId, isNonPersistentIncident, detailRefreshNonce])

  const handleRefreshDetail = useCallback(() => {
    if (!selectedIncidentId || isNonPersistentIncident || loadingIncidentDetail) return
    setIncidentDetailError(null)
    setDetailRefreshNonce((n) => n + 1)
  }, [selectedIncidentId, isNonPersistentIncident, loadingIncidentDetail])

  const handleIncidentUpdated = useCallback((updatedIncident, options = {}) => {
    const updatedId = updatedIncident?.incident_id
    if (!updatedId) return

    setUpdatedById((prev) => ({
      ...prev,
      [updatedId]: updatedIncident,
    }))

    if (activeDetailIdRef.current === updatedId) {
      setIncidentDetail((prev) =>
        prev && prev.incident_id === updatedId
          ? { ...prev, ...updatedIncident }
          : updatedIncident
      )
      setIncidentDetailError(null)
      if (options?.refreshDetail) {
        setDetailRefreshNonce((n) => n + 1)
      }
    }

    if (typeof manualRefresh === 'function') {
      manualRefresh()
    }
  }, [manualRefresh])

  const features = incident?.top_contributing_features ?? []
  const cleanIncidentEndpoint = sanitizePivotEndpoint(incident?.path)
  const canPivotEndpoint =
    typeof onPivotToLogs === 'function' && Boolean(cleanIncidentEndpoint)

  return (
    <div className="page-container">
      <div className="page-header">
        <h1>🧠 Explainability Inspector</h1>
        <p className="subtitle">
          Per-feature reconstruction error breakdown for detected anomaly incidents.
        </p>
      </div>

      <RefreshBar
        lastRefreshed={lastRefreshed}
        refreshPaused={refreshPaused}
        refreshCount={refreshCount}
        onRefresh={manualRefresh}
        onTogglePause={togglePause}
        loading={loading}
      />

      {incidentsError && (
        <div className="error-banner">⚠ Cannot reach backend: {incidentsError}</div>
      )}

      {/* Disclaimer — always visible */}
      <div className="disclaimer-box mb-lg">
        <strong>⚠ Important — Explainability Disclaimer:</strong><br />
        The features below show <strong>per-feature reconstruction error contributions</strong> from the LSTM Autoencoder.
        A high reconstruction error on a feature means the model found that feature deviated most from the learned normal traffic baseline.
        <br /><br />
        <strong>These are statistical reconstruction-error contributions, NOT proven causal root causes.</strong>
        Correlation does not imply causation. Use these signals for investigation guidance only.
      </div>

      {incidentList.length === 0 ? (
        <div className="card">
          <div className="empty-state">
            <div className="empty-icon">🧠</div>
            <p>No anomaly incidents recorded yet.<br />The detector will explain anomalies as they are detected.</p>
          </div>
        </div>
      ) : (
        <>
          <IncidentSelector
            incidents={incidentList}
            selectedKey={activeSelectKey}
            onSelect={setSelectedKey}
          />

          {incident && (
            <>
              {/* Incident metadata */}
              <div className="card mb-lg">
                <div className="flex-between mb-md" style={{ flexWrap: 'wrap', gap: 'var(--spacing-sm)' }}>
                  <div className="section-title" style={{ marginBottom: 0, paddingBottom: 0, borderBottom: 'none' }}>
                    Incident Details
                  </div>
                  <div className="flex-center gap-sm" style={{ flexWrap: 'wrap' }}>
                    {incident.incident_id && (
                      <span className="badge badge-info text-mono">{incident.incident_id}</span>
                    )}
                    {incident.severity && (
                      <span className={`badge ${incident.severity === 'Critical' || incident.severity === 'High' ? 'badge-danger' : 'badge-warning'}`}>
                        {incident.severity}
                      </span>
                    )}
                    {incident.status && (
                      <span className="badge badge-muted">{incident.status}</span>
                    )}
                    {canPivotEndpoint && (
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        onClick={() =>
                          onPivotToLogs({
                            endpoint: cleanIncidentEndpoint,
                            timestamp_utc: incident.timestamp_utc,
                            window_seconds: 30,
                          })
                        }
                        title={`Open Log Explorer filtered to ${cleanIncidentEndpoint} (±30s)`}
                      >
                        Inspect Endpoint Logs
                      </button>
                    )}
                  </div>
                </div>
                <div className="grid-4">
                  <div>
                    <div className="metric-label">Timestamp (UTC)</div>
                    <div style={{ marginTop: 4, fontSize: '0.82rem', fontFamily: 'var(--font-mono)', color: 'var(--color-text-muted)' }}>
                      {new Date(incident.timestamp_utc).toLocaleString('en-IN', {
                        timeZone: 'UTC',
                        hour12: false,
                      })}
                    </div>
                  </div>
                  <div>
                    <div className="metric-label">Endpoint</div>
                    <div style={{ marginTop: 4, fontSize: '0.9rem', fontFamily: 'var(--font-mono)', color: 'var(--color-info)' }}>
                      {incident.path}
                    </div>
                  </div>
                  <div>
                    <div className="metric-label">HTTP Status</div>
                    <div style={{ marginTop: 4 }}>
                      <span className={`badge ${incident.status_code < 400 ? 'badge-success' : 'badge-danger'}`}>
                        {incident.status_code}
                      </span>
                    </div>
                  </div>
                  <div>
                    <div className="metric-label">Response Time</div>
                    <div style={{ marginTop: 4, fontSize: '0.9rem', fontFamily: 'var(--font-mono)', color: 'var(--color-text)' }}>
                      {incident.response_time_ms?.toFixed(1)} ms
                    </div>
                  </div>
                </div>

                <div className="grid-2 mt-md">
                  <div>
                    <div className="metric-label">Reconstruction Error</div>
                    <div className="metric-value" style={{ color: 'var(--color-danger)', fontSize: '1.5rem' }}>
                      {incident.reconstruction_error?.toFixed(8)}
                    </div>
                  </div>
                  <div>
                    <div className="metric-label">Anomaly Threshold</div>
                    <div className="metric-value" style={{ color: 'var(--color-warning)', fontSize: '1.5rem' }}>
                      {incident.threshold?.toFixed(8)}
                    </div>
                  </div>
                </div>

                {incident.explanation && (
                  <div className="mt-md" style={{
                    fontSize: '0.78rem', color: 'var(--color-text-muted)',
                    padding: 'var(--spacing-sm)', background: 'var(--color-bg-elevated)',
                    borderRadius: 'var(--radius-sm)', lineHeight: 1.6,
                  }}>
                    {incident.explanation}
                  </div>
                )}
              </div>

              {/* Incident Triage Workbench (Stage 3.3.3B) */}
              <IncidentTriagePanel
                incidentId={selectedIncidentId}
                incident={incident}
                detail={incidentDetail}
                loadingDetail={loadingIncidentDetail}
                detailError={incidentDetailError}
                onRefreshDetail={handleRefreshDetail}
                onUpdated={handleIncidentUpdated}
                onPivotToLogs={onPivotToLogs}
              />

              {/* Incident Lifecycle & Audit Timeline (Stage 6.4) */}
              <IncidentLifecyclePanel
                incidentId={selectedIncidentId}
                incident={incident}
                detail={incidentDetail}
                loadingDetail={loadingIncidentDetail}
                detailError={incidentDetailError}
                onRefreshDetail={handleRefreshDetail}
                onUpdated={handleIncidentUpdated}
              />

              {/* Feature Visualization */}
              {features.length > 0 ? (
                <div className="card mb-lg">
                  <div className="section-title">Top Contributing Features (by Reconstruction Error)</div>
                  <FeatureBarChart features={features} />

                  {/* Feature detail cards */}
                  <div className="grid-3 mt-lg">
                    {features.map((f, i) => (
                      <div key={f.feature ?? `feature-${i}`} style={{
                        background: 'var(--color-bg-elevated)',
                        borderRadius: 'var(--radius-sm)',
                        border: `1px solid ${i === 0 ? 'rgba(239,68,68,0.3)' : i === 1 ? 'rgba(249,115,22,0.3)' : 'rgba(245,158,11,0.3)'}`,
                        padding: 'var(--spacing-md)',
                      }}>
                        <div className="flex-between mb-sm">
                          <span style={{
                            fontSize: '0.72rem', fontWeight: 700,
                            color: i === 0 ? 'var(--color-danger)' : i === 1 ? '#f97316' : 'var(--color-warning)',
                          }}>
                            #{f.rank} {i === 0 ? '— HIGHEST' : ''}
                          </span>
                          <span className={`badge ${i === 0 ? 'badge-danger' : i === 1 ? 'badge-warning' : 'badge-info'}`}>
                            {f.metric_type?.replace(/_/g, ' ')}
                          </span>
                        </div>
                        <div style={{ fontWeight: 600, fontSize: '0.9rem', marginBottom: 6, fontFamily: 'var(--font-mono)', color: 'var(--color-text)' }}>
                          {f.feature}
                        </div>
                        <div style={{ fontSize: '0.78rem', color: 'var(--color-text-muted)', marginBottom: 8, lineHeight: 1.4 }}>
                          {FEATURE_DESCRIPTIONS[f.feature] ?? ''}
                        </div>
                        <div>
                          <span style={{ fontSize: '0.72rem', color: 'var(--color-text-dim)' }}>Reconstruction Error: </span>
                          <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--color-danger)', fontSize: '0.85rem' }}>
                            {f.reconstruction_error?.toFixed(8)}
                          </span>
                        </div>
                        <div className="mt-sm" style={{
                          fontSize: '0.72rem', color: 'var(--color-text-dim)',
                          fontStyle: 'italic', lineHeight: 1.4,
                        }}>
                          {f.note}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="card mb-lg">
                  <div className="empty-state">
                    <p>No per-feature breakdown available for this incident.</p>
                  </div>
                </div>
              )}

              {/* Incident Correlated Logs (Stage 6.2) */}
              <IncidentCorrelatedLogs
                incidentId={selectedIncidentId}
                onPivotToLogs={onPivotToLogs}
              />
            </>
          )}
        </>
      )}
    </div>
  )
}
