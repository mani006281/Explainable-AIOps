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

function formatTimestampUtc(ts) {
  if (!ts) return '—'
  try {
    const d = new Date(ts)
    if (Number.isNaN(d.getTime())) return String(ts)
    return `${d.toLocaleString('en-IN', {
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

const QUEUE_METRIC_DEFS = Object.freeze([
  { key: 'pending', label: 'Pending Total', tone: 'var(--color-info)' },
  { key: 'unclaimed_logs', label: 'Unclaimed Logs', tone: 'var(--color-text)' },
  { key: 'processing', label: 'Processing', tone: 'var(--color-info)' },
  { key: 'reprocess_queued', label: 'Reprocess Queued', tone: 'var(--color-warning)' },
  { key: 'inference_recorded', label: 'Inference Recorded', tone: 'var(--color-warning)' },
  { key: 'completed', label: 'Completed', tone: 'var(--color-success)' },
  { key: 'failed', label: 'Retryable Failed', tone: 'var(--color-warning)' },
  { key: 'failed_permanent', label: 'Failed Permanent', tone: 'var(--color-danger)' },
  { key: 'skipped', label: 'Skipped', tone: 'var(--color-text-muted)' },
  { key: 'insufficient_window', label: 'Insufficient Window', tone: 'var(--color-text-muted)' },
  { key: 'correlation_pending', label: 'Correlation Pending', tone: 'var(--color-warning)' },
])

export default function SystemHealthPage({ data }) {
  const { health, dbHealth, aiopsStatus, pipelineStatus,
          healthError, dbError, aiopsError, pipelineError,
          loading, lastRefreshed, refreshPaused, refreshCount,
          manualRefresh, togglePause } = data

  const backendOnline = !!health && !healthError
  const dbOnline      = !!dbHealth && !dbError
  const modelLoaded   = aiopsStatus?.artifacts_loaded === true
  const detectorReady = aiopsStatus?.detector_ready === true
  const browserOrigin =
    typeof window !== 'undefined' && window.location?.origin
      ? window.location.origin
      : 'Same-origin'

  const workerInfo = pipelineStatus?.worker ?? null
  const checkpointInfo = pipelineStatus?.checkpoint ?? null
  const queueAvailable =
    pipelineStatus?.storage_available === true &&
    pipelineStatus?.queue_counts !== null &&
    typeof pipelineStatus?.queue_counts === 'object'
  const queueCounts = queueAvailable ? pipelineStatus.queue_counts : null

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
            label="Dashboard Origin"
            icon="🌐"
            value={browserOrigin}
            color="var(--color-info)"
            detail="Current browser origin (backend enforces AIOPS_CORS_ORIGINS)"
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
            detail="Auto-polling /health, /health/database, /aiops/status, /aiops/pipeline/status, /aiops/incidents, and /aiops/incidents/summary"
          />
        </div>
      </div>

      {/* Log-to-LSTM Background Pipeline (Read-Only) */}
      <div className="mt-lg">
        <div className="section-title">Log-to-LSTM Background Pipeline</div>

        {pipelineError && (
          <div className="error-banner" role="alert">
            ⚠ Pipeline status unavailable: {pipelineError}
          </div>
        )}

        {pipelineStatus && pipelineStatus.storage_available === false && (
          <div
            className="mb-md"
            role="status"
            style={{
              padding: 'var(--spacing-sm) var(--spacing-md)',
              borderRadius: 'var(--radius-sm)',
              background: 'rgba(245,158,11,0.1)',
              border: '1px solid rgba(245,158,11,0.3)',
              color: 'var(--color-warning)',
              fontSize: '0.8rem',
            }}
          >
            <strong>⚠ Persistent Queue Storage Unavailable:</strong> Storage mode is{' '}
            <code>{pipelineStatus.storage_mode || 'unavailable'}</code>. Live worker diagnostics remain
            shown; persisted queue counts are unavailable.
          </div>
        )}

        <div className="grid-2 gap-lg mb-lg">
          {/* Worker Diagnostics */}
          <div className="card">
            <div className="section-title">Background Worker</div>
            <HealthRow
              label="Worker State"
              icon="⚙️"
              value={
                workerInfo
                  ? (workerInfo.running ? '✓ Running' : '⏸ Stopped')
                  : (pipelineError ? 'Unavailable' : '—')
              }
              color={
                workerInfo
                  ? (workerInfo.running ? 'var(--color-success)' : 'var(--color-warning)')
                  : 'var(--color-text-dim)'
              }
              detail="Single-process coalescing daemon (--workers 1)"
            />
            <HealthRow
              label="Thread Alive"
              icon="🧵"
              value={
                workerInfo
                  ? (workerInfo.thread_alive ? 'Yes' : 'No')
                  : '—'
              }
              color={workerInfo?.thread_alive ? 'var(--color-success)' : 'var(--color-text-muted)'}
            />
            <HealthRow
              label="Auto-Analysis"
              icon="🤖"
              value={
                workerInfo
                  ? (workerInfo.auto_analyze_enabled ? 'Enabled' : 'Disabled')
                  : '—'
              }
              color={workerInfo?.auto_analyze_enabled ? 'var(--color-success)' : 'var(--color-warning)'}
              detail="Controlled via AIOPS_AUTO_ANALYZE_LOGS"
            />
            <HealthRow
              label="Passes Completed"
              icon="🔢"
              value={
                typeof workerInfo?.passes_completed === 'number'
                  ? workerInfo.passes_completed
                  : '—'
              }
              color="var(--color-info)"
            />
            <HealthRow
              label="Last Run (UTC)"
              icon="🕒"
              value={workerInfo ? (workerInfo.last_run_at ? formatTimestampUtc(workerInfo.last_run_at) : 'Never') : '—'}
              color="var(--color-text-muted)"
            />
            <HealthRow
              label="Last Error"
              icon="🛡️"
              value={
                workerInfo
                  ? (workerInfo.last_error || 'None')
                  : '—'
              }
              color={workerInfo?.last_error ? 'var(--color-danger)' : 'var(--color-success)'}
              detail="Sanitized diagnostic summary only"
            />
          </div>

          {/* Checkpoint & Storage */}
          <div className="card">
            <div className="section-title">Checkpoint &amp; Storage</div>
            <HealthRow
              label="Configuration"
              icon="✅"
              value={
                pipelineStatus
                  ? (pipelineStatus.config_valid ? '✓ Valid' : '✗ Invalid')
                  : '—'
              }
              color={
                pipelineStatus
                  ? (pipelineStatus.config_valid ? 'var(--color-success)' : 'var(--color-danger)')
                  : 'var(--color-text-dim)'
              }
            />
            <HealthRow
              label="Queue Storage"
              icon="🗄️"
              value={
                pipelineStatus
                  ? (pipelineStatus.storage_available ? '✓ Available' : 'Unavailable')
                  : '—'
              }
              color={
                pipelineStatus
                  ? (pipelineStatus.storage_available ? 'var(--color-success)' : 'var(--color-danger)')
                  : 'var(--color-text-dim)'
              }
            />
            <HealthRow
              label="Storage Mode"
              icon="🔌"
              value={pipelineStatus?.storage_mode ?? '—'}
              color={pipelineStatus?.storage_available ? 'var(--color-info)' : 'var(--color-warning)'}
            />
            <HealthRow
              label="Pipeline Name"
              icon="🏷️"
              value={checkpointInfo?.pipeline_name ?? pipelineStatus?.pipeline_name ?? '—'}
              color="var(--color-text-muted)"
            />
            <HealthRow
              label="Checkpoint State"
              icon="📍"
              value={
                checkpointInfo
                  ? (checkpointInfo.active ? '✓ Active' : 'Inactive')
                  : '—'
              }
              color={checkpointInfo?.active ? 'var(--color-success)' : 'var(--color-warning)'}
            />
            <HealthRow
              label="Activated At (UTC)"
              icon="⏱️"
              value={
                checkpointInfo
                  ? (checkpointInfo.activated_at_utc ? formatTimestampUtc(checkpointInfo.activated_at_utc) : '—')
                  : '—'
              }
              color="var(--color-text-muted)"
            />
          </div>
        </div>

        {/* Queue Breakdown */}
        <div className="card">
          <div className="flex-between mb-md" style={{ flexWrap: 'wrap', gap: 'var(--spacing-sm)' }}>
            <div className="section-title" style={{ marginBottom: 0, paddingBottom: 0, borderBottom: 'none' }}>
              Persisted Pipeline Queue Breakdown
            </div>
            <span className={`badge ${queueAvailable ? 'badge-success' : 'badge-warning'}`}>
              {queueAvailable ? `Mode: ${pipelineStatus.storage_mode}` : 'Storage Unavailable'}
            </span>
          </div>

          <div className="grid-4">
            {QUEUE_METRIC_DEFS.map((item) => {
              const rawCount = queueCounts?.[item.key]
              const displayValue =
                queueAvailable && typeof rawCount === 'number' && Number.isFinite(rawCount)
                  ? rawCount
                  : '—'
              return (
                <div
                  key={item.key}
                  style={{
                    background: 'var(--color-bg-elevated)',
                    border: '1px solid var(--color-border-soft)',
                    borderRadius: 'var(--radius-sm)',
                    padding: 'var(--spacing-sm) var(--spacing-md)',
                  }}
                >
                  <div className="metric-label" style={{ marginTop: 0 }}>
                    {item.label}
                  </div>
                  <div
                    className="metric-value"
                    style={{
                      fontSize: '1.35rem',
                      marginTop: 4,
                      color: queueAvailable ? item.tone : 'var(--color-text-dim)',
                    }}
                  >
                    {displayValue}
                  </div>
                  <div className="text-mono" style={{ fontSize: '0.7rem', color: 'var(--color-text-dim)', marginTop: 2 }}>
                    {item.key}
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      </div>

      {/* Errors Section */}
      {(healthError || dbError || aiopsError || pipelineError) && (
        <div className="mt-lg">
          <div className="section-title">Active Errors</div>
          {healthError && <div className="error-banner">FastAPI: {healthError}</div>}
          {dbError && <div className="error-banner">Database: {dbError}</div>}
          {aiopsError && <div className="error-banner">AIOps: {aiopsError}</div>}
          {pipelineError && <div className="error-banner">Pipeline: {pipelineError}</div>}
          <div style={{ marginTop: 'var(--spacing-sm)', fontSize: '0.78rem', color: 'var(--color-text-dim)' }}>
            Start the FastAPI backend with: <code style={{ color: 'var(--color-primary)' }}>uvicorn app.main:app --reload --host 127.0.0.1 --port 8000</code>
          </div>
        </div>
      )}
    </div>
  )
}
