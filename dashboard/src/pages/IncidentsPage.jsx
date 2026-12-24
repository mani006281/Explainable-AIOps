import { useState } from 'react'
import RefreshBar from '../components/RefreshBar'
import { sanitizePivotEndpoint } from './LogExplorerPage'

function StatusCodeBadge({ code }) {
  if (!code) return <span className="badge badge-muted">—</span>
  if (code < 300) return <span className="badge badge-success">{code}</span>
  if (code < 400) return <span className="badge badge-info">{code}</span>
  if (code < 500) return <span className="badge badge-warning">{code}</span>
  return <span className="badge badge-danger">{code}</span>
}

function formatTimestamp(ts) {
  try {
    const d = new Date(ts)
    if (Number.isNaN(d.getTime())) return String(ts ?? '—')
    return d.toLocaleString('en-IN', {
      timeZone: 'UTC',
      month: 'short', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit',
      hour12: false,
    })
  } catch { return ts }
}

export default function IncidentsPage({ data, onSelectIncident, onPivotToLogs }) {
  const { incidents, incidentsError, loading, lastRefreshed,
          refreshPaused, refreshCount, manualRefresh, togglePause } = data

  const [selectedIdx, setSelectedIdx] = useState(null)
  const [filter, setFilter] = useState('')

  const incidentList = incidents?.incidents ?? []
  const incidentCount = incidents?.incident_count ?? 0

  const filtered = filter
    ? incidentList.filter(i =>
        i.path?.toLowerCase().includes(filter.toLowerCase()) ||
        String(i.status_code).includes(filter) ||
        i.top_contributing_features?.[0]?.feature?.toLowerCase().includes(filter.toLowerCase())
      )
    : incidentList

  const handleRowClick = (inc, idx) => {
    setSelectedIdx(idx)
    if (onSelectIncident) onSelectIncident(inc)
  }

  return (
    <div className="page-container">
      <div className="page-header">
        <h1>🚨 Incident History</h1>
        <p className="subtitle">
          Persistent anomaly incident log stored in PostgreSQL (up to {incidents?.max_capacity ?? 100} most recent shown, with bounded in-memory fallback).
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

      {/* Stats Row */}
      <div className="grid-3 mb-lg">
        <div className="card">
          <div className="card-title">Total Incidents</div>
          <div className="metric-value mt-sm" style={{
            color: incidentCount > 0 ? 'var(--color-danger)' : 'var(--color-success)',
            fontSize: '2rem',
          }}>
            {incidentCount}
          </div>
          <div className="metric-label">anomalies recorded</div>
        </div>
        <div className="card">
          <div className="card-title">Max Capacity</div>
          <div className="metric-value mt-sm" style={{ fontSize: '2rem', color: 'var(--color-info)' }}>
            {incidents?.max_capacity ?? 100}
          </div>
          <div className="metric-label">max returned per query (with memory fallback)</div>
        </div>
        <div className="card">
          <div className="card-title">Avg Reconstruction Error</div>
          <div className="metric-value mt-sm" style={{ fontSize: '1.4rem', color: 'var(--color-warning)' }}>
            {incidentList.length > 0
              ? (incidentList.reduce((s, i) => s + (i.reconstruction_error ?? 0), 0) / incidentList.length).toFixed(6)
              : '—'}
          </div>
          <div className="metric-label">across all recorded incidents</div>
        </div>
      </div>

      {/* Disclaimer */}
      <div className="disclaimer-box mb-lg">
        <strong>⚠ Note:</strong> {incidents?.explanation_disclaimer ?? 'Feature contributions represent reconstruction-error contributions from the LSTM Autoencoder, not proven causal root causes.'}
      </div>

      {/* Filter */}
      <div className="flex-between mb-md">
        <div className="section-title" style={{ marginBottom: 0 }}>
          Incident Log {filtered.length !== incidentList.length && `(${filtered.length} of ${incidentList.length} shown)`}
        </div>
        <input
          type="text"
          aria-label="Filter incidents by path, status, or feature"
          placeholder="Filter by path, status, or feature…"
          value={filter}
          onChange={e => setFilter(e.target.value)}
          style={{
            background: 'var(--color-bg-elevated)',
            border: '1px solid var(--color-border)',
            borderRadius: 'var(--radius-sm)',
            color: 'var(--color-text)',
            padding: '5px 12px',
            fontSize: '0.8rem',
            width: 260,
          }}
        />
      </div>

      {/* Table */}
      {loading && !incidents ? (
        <div className="loading-state"><div className="spinner" /><span>Loading incidents…</span></div>
      ) : filtered.length === 0 ? (
        <div className="card">
          <div className="empty-state">
            <div className="empty-icon">{incidentList.length === 0 ? '✅' : '🔍'}</div>
            <p>
              {incidentList.length === 0
                ? 'No anomaly incidents recorded yet. The detector is monitoring live traffic.'
                : 'No incidents match your filter.'}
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
                <th>Status</th>
                <th>Latency (ms)</th>
                <th>Recon. Error</th>
                <th>Threshold</th>
                <th>Top Feature</th>
                <th>XAI</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((inc, i) => {
                const topFeat = inc.top_contributing_features?.[0]
                const rowKey = inc.incident_id ?? `${inc.timestamp_utc ?? 'row'}-${inc.path ?? ''}-${i}`
                const cleanEndpoint = sanitizePivotEndpoint(inc?.path)
                const canPivot = typeof onPivotToLogs === 'function' && Boolean(cleanEndpoint)
                return (
                  <tr
                    key={rowKey}
                    className={`row-anomaly${selectedIdx === i ? ' row-selected' : ''}`}
                    onClick={() => handleRowClick(inc, i)}
                    title="Click to view explainability details"
                  >
                    <td style={{ color: 'var(--color-text-dim)', fontSize: '0.75rem' }}>{i + 1}</td>
                    <td className="text-mono" style={{ fontSize: '0.76rem', color: 'var(--color-text-muted)', whiteSpace: 'nowrap' }}>
                      {formatTimestamp(inc.timestamp_utc)}
                    </td>
                    <td className="text-mono" style={{ color: 'var(--color-info)', fontSize: '0.82rem' }}>
                      {inc.path}
                    </td>
                    <td><StatusCodeBadge code={inc.status_code} /></td>
                    <td className="text-mono" style={{ fontSize: '0.82rem' }}>
                      {inc.response_time_ms?.toFixed(1)}
                    </td>
                    <td className="text-mono" style={{ color: 'var(--color-danger)', fontSize: '0.82rem' }}>
                      {inc.reconstruction_error?.toFixed(6)}
                    </td>
                    <td className="text-mono" style={{ color: 'var(--color-warning)', fontSize: '0.82rem' }}>
                      {inc.threshold?.toFixed(6)}
                    </td>
                    <td style={{ color: 'var(--color-warning)', fontSize: '0.8rem' }}>
                      {topFeat?.feature ?? '—'}
                    </td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <div className="flex-center gap-xs" style={{ whiteSpace: 'nowrap' }}>
                        <button
                          type="button"
                          onClick={() => handleRowClick(inc, i)}
                          aria-label={`View explainability details for ${inc.incident_id || `incident ${i + 1}`}`}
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
                          View →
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
                            title={`Inspect logs for ${cleanEndpoint} (±30s) in Log Explorer`}
                            aria-label={`Inspect logs for ${inc.incident_id || cleanEndpoint} in Log Explorer`}
                            style={{ padding: '2px 7px', fontSize: '0.7rem' }}
                          >
                            Logs →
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
    </div>
  )
}
