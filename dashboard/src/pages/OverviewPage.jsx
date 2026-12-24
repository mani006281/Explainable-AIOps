import StatusCard from '../components/StatusCard'
import RefreshBar from '../components/RefreshBar'

export default function OverviewPage({ data, onNavigate }) {
  const { health, dbHealth, aiopsStatus, incidents, pipelineStatus, incidentSummary,
          healthError, dbError, aiopsError, incidentsError, pipelineError,
          loading, lastRefreshed, refreshPaused, refreshCount,
          manualRefresh, togglePause } = data

  const latestResult  = aiopsStatus?.latest_detection_result
  const incidentList  = incidents?.incidents ?? []
  const hasSummaryTotal = typeof incidentSummary?.total_incidents === 'number'
  const incidentCount = hasSummaryTotal
    ? incidentSummary.total_incidents
    : (incidents?.total_count ?? incidents?.incident_count ?? 0)
  const openIncidentCount =
    typeof incidentSummary?.status_counts?.Open === 'number'
      ? incidentSummary.status_counts.Open
      : null
  const isDetectorReady = aiopsStatus?.detector_ready === true
  const pipelineWorker = pipelineStatus?.worker ?? null
  const pipelineQueueAvailable =
    pipelineStatus?.storage_available === true &&
    pipelineStatus?.queue_counts !== null &&
    typeof pipelineStatus?.queue_counts === 'object'
  const pipelinePending = pipelineQueueAvailable
    ? pipelineStatus.queue_counts.pending
    : '—'

  return (
    <div className="page-container">
      <div className="page-header">
        <h1>📊 Dashboard Overview</h1>
        <p className="subtitle">
          Real-time monitoring of the e-commerce application and LSTM anomaly detector.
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

      {/* System Health Cards */}
      <div className="section-title">System Health</div>
      <div className="grid-4 mb-lg">
        <StatusCard
          title="FastAPI Backend"
          icon="🖥️"
          status={health ? 'ok' : 'error'}
          detail={health ? `Status: ${health.status}` : null}
          error={healthError}
          loading={loading && !health}
        />
        <StatusCard
          title="PostgreSQL Database"
          icon="🗄️"
          status={dbHealth ? 'ok' : 'error'}
          detail={dbHealth ? `Database: ${dbHealth.database}` : null}
          error={dbError}
          loading={loading && !dbHealth}
        />
        <StatusCard
          title="LSTM Model"
          icon="🤖"
          status={aiopsStatus?.artifacts_loaded ? 'ok' : 'error'}
          detail={aiopsStatus ? `Threshold: ${aiopsStatus.saved_threshold?.toFixed(6)}` : null}
          error={aiopsError}
          loading={loading && !aiopsStatus}
        />
        <StatusCard
          title="Anomaly Detector"
          icon="🔍"
          status={isDetectorReady ? 'ok' : (aiopsStatus ? 'warning' : 'error')}
          metric={aiopsStatus ? `${aiopsStatus.window_size}/${aiopsStatus.window_capacity}` : '—'}
          metricLabel="Window observations"
          detail={isDetectorReady ? 'Ready — inference active' : (aiopsStatus ? `Warming up (need ${aiopsStatus.window_capacity})` : null)}
          error={aiopsError}
          loading={loading && !aiopsStatus}
        />
      </div>

      {/* Concise Log-to-LSTM Pipeline Indicator */}
      <div className="card mb-lg" style={{ padding: 'var(--spacing-md) var(--spacing-lg)' }}>
        <div className="flex-between" style={{ flexWrap: 'wrap', gap: 'var(--spacing-sm)' }}>
          <div className="flex-center gap-md" style={{ flexWrap: 'wrap' }}>
            <span className="card-title" style={{ marginBottom: 0 }}>Log Pipeline</span>
            {pipelineError ? (
              <span className="badge badge-danger">Unavailable: {pipelineError}</span>
            ) : !pipelineStatus ? (
              <span className="badge badge-muted">Checking…</span>
            ) : (
              <>
                <span className={`badge ${pipelineWorker?.running ? 'badge-success' : 'badge-warning'}`}>
                  Worker: {pipelineWorker?.running ? 'Running' : 'Stopped'}
                </span>
                <span className="badge badge-info text-mono">
                  Pending: {pipelinePending}
                </span>
                <span className={`badge ${pipelineStatus.storage_available ? 'badge-muted' : 'badge-warning'}`}>
                  Storage: {pipelineStatus.storage_mode || 'unavailable'}
                </span>
              </>
            )}
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => onNavigate('health')}
          >
            Pipeline Health →
          </button>
        </div>
      </div>

      {/* Anomaly Snapshot */}
      <div className="section-title">Latest Anomaly Decision</div>
      {latestResult ? (
        <div className="card mb-lg">
          <div className={`anomaly-alert-banner ${latestResult.is_anomaly ? 'is-anomaly' : 'is-normal'}`}>
            {latestResult.is_anomaly
              ? '🚨 ANOMALY DETECTED — Reconstruction error exceeds threshold'
              : '✓ NORMAL — Traffic pattern within expected baseline'}
          </div>
          <div className="grid-4">
            <div>
              <div className="metric-label">Reconstruction Error</div>
              <div className="metric-value" style={{
                color: latestResult.is_anomaly ? 'var(--color-danger)' : 'var(--color-success)',
                fontSize: '1.5rem'
              }}>
                {latestResult.reconstruction_error?.toFixed(6) ?? '—'}
              </div>
            </div>
            <div>
              <div className="metric-label">Anomaly Threshold</div>
              <div className="metric-value" style={{ fontSize: '1.5rem', color: 'var(--color-warning)' }}>
                {latestResult.threshold?.toFixed(6) ?? '—'}
              </div>
            </div>
            <div>
              <div className="metric-label">Window Size</div>
              <div className="metric-value" style={{ fontSize: '1.5rem', color: 'var(--color-info)' }}>
                {latestResult.window_size ?? '—'}/{aiopsStatus?.window_capacity ?? 10}
              </div>
            </div>
            <div>
              <div className="metric-label">Incidents Recorded</div>
              <button
                type="button"
                className="metric-value"
                style={{
                  fontSize: '1.5rem',
                  color: incidentCount > 0 ? 'var(--color-danger)' : 'var(--color-success)',
                  cursor: 'pointer',
                  background: 'none',
                  border: 'none',
                  padding: 0,
                  textAlign: 'left',
                }}
                onClick={() => onNavigate('incidents')}
                title="Click to view incident history"
                aria-label={`View incident history (${incidentCount} total${openIncidentCount !== null ? `, ${openIncidentCount} open` : ''})`}
              >
                {incidentCount}
              </button>
              {openIncidentCount !== null && (
                <div style={{ marginTop: 4, fontSize: '0.74rem', color: 'var(--color-text-muted)' }}>
                  Open: <strong style={{ color: openIncidentCount > 0 ? 'var(--color-warning)' : 'var(--color-success)' }}>{openIncidentCount}</strong>
                </div>
              )}
            </div>
          </div>

          {latestResult.top_feature_contributor && (
            <div className="mt-md">
              <div className="metric-label" style={{ marginBottom: 6 }}>Top Contributing Feature</div>
              <span className="badge badge-warning" style={{ fontSize: '0.8rem' }}>
                {latestResult.top_feature_contributor.feature} &nbsp;|&nbsp; MSE: {latestResult.top_feature_contributor.mse?.toFixed(6)}
              </span>
            </div>
          )}
        </div>
      ) : (
        <div className="card mb-lg">
          {aiopsError ? (
            <div className="error-banner">⚠ Cannot connect to backend: {aiopsError}</div>
          ) : !isDetectorReady ? (
            <div className="empty-state">
              <div className="empty-icon">⏳</div>
              <p>Detector warming up. Need {aiopsStatus?.window_capacity ?? 10} HTTP observations. Currently: {aiopsStatus?.window_size ?? 0}.</p>
            </div>
          ) : (
            <div className="loading-state"><div className="spinner" /><span>Loading…</span></div>
          )}
        </div>
      )}

      {/* Recent Incidents Preview */}
      <div className="flex-between mb-md">
        <div className="section-title" style={{ marginBottom: 0 }}>Recent Incidents</div>
        <button className="btn btn-ghost btn-sm" onClick={() => onNavigate('incidents')}>
          View all →
        </button>
      </div>

      {incidentsError ? (
        <div className="error-banner">⚠ {incidentsError}</div>
      ) : incidentList.length === 0 ? (
        <div className="card">
          <div className="empty-state">
            <div className="empty-icon">✅</div>
            <p>{isDetectorReady ? 'No anomaly incidents recorded.' : 'Detector not yet ready.'}</p>
          </div>
        </div>
      ) : (
        <div className="card">
          <div className="data-table-wrapper">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time (UTC)</th>
                  <th>Endpoint</th>
                  <th>Status</th>
                  <th>Latency</th>
                  <th>Recon. Error</th>
                  <th>Top Feature</th>
                </tr>
              </thead>
              <tbody>
                {incidentList.slice(0, 5).map((inc, i) => {
                  const topFeat = inc.top_contributing_features?.[0]
                  const rowKey = inc.incident_id ?? `${inc.timestamp_utc ?? 'row'}-${inc.path ?? ''}-${i}`
                  return (
                    <tr key={rowKey} className="row-anomaly">
                      <td className="text-mono" style={{ fontSize: '0.78rem', color: 'var(--color-text-muted)' }}>
                        {new Date(inc.timestamp_utc).toLocaleTimeString('en-IN', {
                          timeZone: 'UTC',
                          hour12: false,
                        })}
                      </td>
                      <td className="text-mono" style={{ color: 'var(--color-info)' }}>{inc.path}</td>
                      <td>
                        <span className={`badge ${inc.status_code < 400 ? 'badge-success' : 'badge-danger'}`}>
                          {inc.status_code}
                        </span>
                      </td>
                      <td className="text-mono">{inc.response_time_ms?.toFixed(1)} ms</td>
                      <td className="text-mono" style={{ color: 'var(--color-danger)' }}>
                        {inc.reconstruction_error?.toFixed(6)}
                      </td>
                      <td style={{ color: 'var(--color-warning)', fontSize: '0.78rem' }}>
                        {topFeat?.feature ?? '—'}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
          {(incidentList.length > 5 || incidentCount > incidentList.length) && (
            <div style={{ textAlign: 'right', marginTop: 'var(--spacing-sm)' }}>
              <button className="btn btn-ghost btn-sm" onClick={() => onNavigate('incidents')}>
                Show all {incidentCount} incidents →
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
