import RefreshBar from '../components/RefreshBar'

function HealthRow({ label, icon, value, color, detail }) {
  return (
    <div style={{
      display: 'flex', alignItems: 'center', justifyContent: 'space-between',
      padding: '12px 0',
      borderBottom: '1px solid var(--color-border-soft)',
    }}>
      <div className="flex-center gap-sm">
        <span style={{ fontSize: '1rem', width: 24, textAlign: 'center' }}>{icon}</span>
        <div>
          <div style={{ fontSize: '0.84rem', fontWeight: 500, color: 'var(--color-text)' }}>{label}</div>
          {detail && <div style={{ fontSize: '0.74rem', color: 'var(--color-text-dim)' }}>{detail}</div>}
        </div>
      </div>
      <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.84rem', color: color ?? 'var(--color-text)' }}>
        {value}
      </div>
    </div>
  )
}

export default function SystemHealthPage({ data }) {
  const { health, dbHealth, aiopsStatus,
          healthError, dbError, aiopsError,
          loading, lastRefreshed, refreshPaused, refreshCount,
          manualRefresh, togglePause } = data

  const backendOnline = !!health && !healthError
  const dbOnline      = !!dbHealth && !dbError
  const modelLoaded   = aiopsStatus?.artifacts_loaded === true
  const detectorReady = aiopsStatus?.detector_ready === true

  return (
    <div className="page-container">
      <div className="page-header">
        <h1>💚 System Health</h1>
        <p className="subtitle">
          Full status check of all application components, model artifacts, and monitoring subsystems.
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

      <div className="grid-2 gap-lg">
        {/* Application Health */}
        <div className="card">
          <div className="section-title">Application</div>

          <HealthRow
            label="FastAPI Backend"
            icon="🖥️"
            value={backendOnline ? '✓ Online' : healthError ?? 'Offline'}
            color={backendOnline ? 'var(--color-success)' : 'var(--color-danger)'}
            detail="E-Commerce API Service"
          />
          <HealthRow
            label="App Status"
            icon="❤️"
            value={health?.status ?? (healthError ? 'Unavailable' : '—')}
            color={health?.status === 'healthy' ? 'var(--color-success)' : 'var(--color-danger)'}
          />
          <HealthRow
            label="PostgreSQL"
            icon="🗄️"
            value={dbOnline ? '✓ Connected' : dbError ?? 'Disconnected'}
            color={dbOnline ? 'var(--color-success)' : 'var(--color-danger)'}
            detail={dbHealth?.database ? `Database: ${dbHealth.database}` : ''}
          />
          <HealthRow
            label="CORS Origin"
            icon="🌐"
            value="localhost:5173"
            color="var(--color-info)"
            detail="React dashboard origin (allowlisted)"
          />
        </div>

        {/* AIOps Engine Health */}
        <div className="card">
          <div className="section-title">AIOps Engine</div>

          <HealthRow
            label="LSTM Autoencoder"
            icon="🤖"
            value={modelLoaded ? '✓ Loaded' : (aiopsError ? 'Error' : '✗ Not loaded')}
            color={modelLoaded ? 'var(--color-success)' : 'var(--color-danger)'}
            detail="Sequence reconstruction model (window = 10)"
          />
          <HealthRow
            label="Feature Scaler"
            icon="📐"
            value={modelLoaded ? '✓ Loaded' : '—'}
            color={modelLoaded ? 'var(--color-success)' : 'var(--color-text-dim)'}
            detail="StandardScaler (12 standardized HTTP features)"
          />
          <HealthRow
            label="Anomaly Threshold"
            icon="📊"
            value={aiopsStatus?.saved_threshold?.toFixed(8) ?? '—'}
            color="var(--color-warning)"
            detail="95th percentile validation error (normal_extended_v1)"
          />
          <HealthRow
            label="Detector Ready"
            icon="🔍"
            value={detectorReady ? '✓ Active' : (aiopsStatus ? '⏳ Warming up' : '—')}
            color={detectorReady ? 'var(--color-success)' : 'var(--color-warning)'}
          />
        </div>

        {/* Detector Configuration */}
        <div className="card">
          <div className="section-title">Detector Configuration</div>

          <HealthRow
            label="Window Capacity"
            icon="🪟"
            value={`${aiopsStatus?.window_capacity ?? 10} observations`}
            color="var(--color-info)"
            detail="LSTM Autoencoder sequence length"
          />
          <HealthRow
            label="Window Size (current)"
            icon="📈"
            value={aiopsStatus ? `${aiopsStatus.window_size} / ${aiopsStatus.window_capacity}` : '—'}
            color="var(--color-info)"
          />
          <HealthRow
            label="Features"
            icon="🔢"
            value="12 features"
            color="var(--color-text-muted)"
            detail="response_time_ms, log_response_time, status codes, endpoints, errors"
          />
          <HealthRow
            label="Detection Method"
            icon="⚙️"
            value="MSE reconstruction error"
            color="var(--color-text-muted)"
            detail="Mean squared error between input & autoencoder output"
          />
        </div>

        {/* Monitoring Config */}
        <div className="card">
          <div className="section-title">Monitoring Configuration</div>

          <HealthRow
            label="Excluded Paths"
            icon="🚫"
            value="/health, /health/database, /aiops/*"
            color="var(--color-text-muted)"
            detail="Monitoring & health routes do not enter the live LSTM window"
          />
          <HealthRow
            label="HTTP OPTIONS"
            icon="🔗"
            value="Excluded"
            color="var(--color-success)"
            detail="CORS preflight requests excluded from LSTM window"
          />
          <HealthRow
            label="Incident History"
            icon="📋"
            value="PostgreSQL + fallback"
            color="var(--color-info)"
            detail="Persistent audit store (max 100 per query, bounded in-memory fallback)"
          />
          <HealthRow
            label="Dashboard Refresh"
            icon="🔄"
            value="Every 5 seconds"
            color="var(--color-success)"
            detail="Auto-polling /health, /health/database, /aiops/status, and /aiops/incidents"
          />
        </div>
      </div>

      {/* Errors Section */}
      {(healthError || dbError || aiopsError) && (
        <div className="mt-lg">
          <div className="section-title">Active Errors</div>
          {healthError && <div className="error-banner">FastAPI: {healthError}</div>}
          {dbError && <div className="error-banner">Database: {dbError}</div>}
          {aiopsError && <div className="error-banner">AIOps: {aiopsError}</div>}
          <div style={{ marginTop: 'var(--spacing-sm)', fontSize: '0.78rem', color: 'var(--color-text-dim)' }}>
            Start the FastAPI backend with: <code style={{ color: 'var(--color-primary)' }}>uvicorn app.main:app --reload --host 127.0.0.1 --port 8000</code>
          </div>
        </div>
      )}
    </div>
  )
}
