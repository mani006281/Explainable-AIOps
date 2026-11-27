import RefreshBar from '../components/RefreshBar'

const THRESHOLD = 0.025898804888129234

function ErrorGauge({ error, threshold }) {
  if (error == null) return null
  const ratio = Math.min(error / (threshold * 4), 1)
  const pct   = (ratio * 100).toFixed(1)
  const color = error > threshold ? 'var(--color-danger)' : 'var(--color-success)'

  return (
    <div>
      <div className="flex-between" style={{ marginBottom: 4 }}>
        <span className="metric-label">Reconstruction Error vs Threshold</span>
        <span style={{ fontSize: '0.78rem', color }}>
          {error > threshold ? '🚨 Anomaly' : '✓ Normal'}
        </span>
      </div>
      <div className="progress-bar-track">
        <div
          className="progress-bar-fill"
          style={{ width: `${pct}%`, background: color }}
        />
      </div>
      <div className="flex-between mt-sm" style={{ fontSize: '0.75rem', color: 'var(--color-text-dim)' }}>
        <span>0</span>
        <span style={{ color: 'var(--color-warning)' }}>
          Threshold: {threshold.toFixed(6)}
        </span>
        <span>{(threshold * 4).toFixed(4)}</span>
      </div>
    </div>
  )
}

export default function AnomalyMonitorPage({ data }) {
  const { aiopsStatus, aiopsError, loading, lastRefreshed,
          refreshPaused, refreshCount, manualRefresh, togglePause } = data

  const latestResult = aiopsStatus?.latest_detection_result
  const threshold    = aiopsStatus?.saved_threshold ?? THRESHOLD
  const isAnomaly    = latestResult?.is_anomaly
  const reconError   = latestResult?.reconstruction_error

  return (
    <div className="page-container">
      <div className="page-header">
        <h1>🔍 Anomaly Monitor</h1>
        <p className="subtitle">
          LSTM Autoencoder reconstruction error monitoring with rolling window of 10 observations.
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

      {aiopsError && (
        <div className="error-banner">⚠ Backend unavailable: {aiopsError}</div>
      )}

      {/* Detector State */}
      <div className="section-title">Detector State</div>
      <div className="grid-3 mb-lg">
        <div className="card">
          <div className="card-title">Model Status</div>
          <div className="mt-sm">
            {aiopsStatus?.artifacts_loaded
              ? <span className="badge badge-success">✓ Loaded</span>
              : <span className="badge badge-danger">✗ Not loaded</span>}
          </div>
          {aiopsStatus?.load_error && (
            <div style={{ marginTop: 8, fontSize: '0.78rem', color: 'var(--color-danger)' }}>
              {aiopsStatus.load_error}
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-title">Rolling Window</div>
          <div className="metric-value mt-sm" style={{ fontSize: '1.6rem', color: 'var(--color-info)' }}>
            {aiopsStatus?.window_size ?? '—'} / {aiopsStatus?.window_capacity ?? 10}
          </div>
          <div className="metric-label">observations collected</div>
          <div className="progress-bar-track mt-sm">
            <div
              className="progress-bar-fill"
              style={{
                width: aiopsStatus
                  ? `${(aiopsStatus.window_size / aiopsStatus.window_capacity) * 100}%`
                  : '0%',
                background: aiopsStatus?.detector_ready ? 'var(--color-success)' : 'var(--color-info)',
              }}
            />
          </div>
        </div>

        <div className="card">
          <div className="card-title">Anomaly Threshold</div>
          <div className="metric-value mt-sm" style={{ fontSize: '1.4rem', color: 'var(--color-warning)' }}>
            {(aiopsStatus?.saved_threshold ?? THRESHOLD).toFixed(6)}
          </div>
          <div className="metric-label">95th percentile validation error</div>
        </div>
      </div>

      {/* Latest Detection Result */}
      <div className="section-title">Latest Detection Result</div>
      {!aiopsStatus?.detector_ready ? (
        <div className="card mb-lg">
          <div className="empty-state">
            <div className="empty-icon">⏳</div>
            <p>Detector is warming up. Need {aiopsStatus?.window_capacity ?? 10} HTTP observations to begin inference.<br/>
              Currently have: {aiopsStatus?.window_size ?? 0}. Send traffic to the FastAPI backend to fill the window.
            </p>
          </div>
        </div>
      ) : latestResult ? (
        <div className="card mb-lg">
          <div className={`anomaly-alert-banner ${isAnomaly ? 'is-anomaly' : 'is-normal'}`}>
            {isAnomaly
              ? `🚨 ANOMALY DETECTED — Error ${reconError?.toFixed(6)} exceeds threshold ${threshold.toFixed(6)}`
              : `✓ NORMAL — Error ${reconError?.toFixed(6)} is below threshold ${threshold.toFixed(6)}`}
          </div>

          <ErrorGauge error={reconError} threshold={threshold} />

          <div className="grid-2 mt-lg">
            <div>
              <div className="metric-label">Reconstruction Error</div>
              <div className="metric-value" style={{
                color: isAnomaly ? 'var(--color-danger)' : 'var(--color-success)',
                fontSize: '1.6rem'
              }}>
                {reconError?.toFixed(8) ?? '—'}
              </div>
            </div>
            <div>
              <div className="metric-label">Top Contributing Feature</div>
              <div style={{ marginTop: 6 }}>
                {latestResult.top_feature_contributor ? (
                  <div>
                    <span className="badge badge-warning" style={{ fontSize: '0.84rem' }}>
                      {latestResult.top_feature_contributor.feature}
                    </span>
                    <div style={{ marginTop: 6, fontSize: '0.78rem', color: 'var(--color-text-muted)' }}>
                      MSE: <span className="text-mono">{latestResult.top_feature_contributor.mse?.toFixed(8)}</span>
                    </div>
                  </div>
                ) : (
                  <span className="text-muted">—</span>
                )}
              </div>
            </div>
          </div>

          {latestResult.error_message && (
            <div className="error-banner mt-md">Inference error: {latestResult.error_message}</div>
          )}
        </div>
      ) : (
        <div className="card mb-lg">
          <div className="loading-state"><div className="spinner" /><span>Waiting for inference…</span></div>
        </div>
      )}

      {/* Disclaimer */}
      <div className="disclaimer-box">
        <strong>⚠ Explainability &amp; Alert Disclaimer:</strong> Feature contributions shown here represent
        per-feature reconstruction error from the LSTM Autoencoder.
        High reconstruction error on a feature means the model found that feature
        deviated most from its learned normal baseline.
        <strong> This is a statistical signal, not a proven causal root cause.</strong>{' '}
        Note: Repeated single-endpoint traffic (such as continuous <code>/health</code> polling) can also trigger
        model-detected anomaly alerts because the model was trained on multi-endpoint transition sequences;
        distinguish statistical model-detected anomalies from confirmed production incidents.
      </div>
    </div>
  )
}
