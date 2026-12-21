export default function RefreshBar({
  lastRefreshed,
  refreshPaused,
  refreshCount,
  onRefresh,
  onTogglePause,
  loading,
  intervalSeconds = null,
  intervalOptions = null,
  onIntervalChange = null,
}) {
  const timeStr = lastRefreshed
    ? lastRefreshed.toLocaleTimeString('en-IN', { hour12: true })
    : '—'

  const hasConfigurableInterval = Array.isArray(intervalOptions) && typeof onIntervalChange === 'function'
  const isAutoOff = hasConfigurableInterval && (!intervalSeconds || intervalSeconds <= 0)

  let statusLabel = refreshPaused ? 'Auto-refresh paused' : 'Auto-refresh every 5s'
  let dotColor = refreshPaused ? 'var(--color-warning)' : 'var(--color-success)'
  if (hasConfigurableInterval) {
    if (isAutoOff) {
      statusLabel = 'Auto-refresh off'
      dotColor = 'var(--color-text-dim)'
    } else if (refreshPaused) {
      statusLabel = `Auto-refresh paused (${intervalSeconds}s)`
      dotColor = 'var(--color-warning)'
    } else {
      statusLabel = `Auto-refresh every ${intervalSeconds}s`
      dotColor = 'var(--color-success)'
    }
  }

  return (
    <div className="flex-between" style={{
      background: 'var(--color-bg-card)',
      border: '1px solid var(--color-border-soft)',
      borderRadius: 'var(--radius-sm)',
      padding: '8px 16px',
      marginBottom: 'var(--spacing-lg)',
      fontSize: '0.78rem',
      color: 'var(--color-text-muted)',
      flexWrap: 'wrap',
      gap: 'var(--spacing-sm)',
    }}>
      <div className="flex-center gap-md" style={{ flexWrap: 'wrap' }}>
        <div className="flex-center gap-xs">
          <span
            style={{
              width: 7, height: 7, borderRadius: '50%', display: 'inline-block', flexShrink: 0,
              background: dotColor,
              boxShadow: isAutoOff ? 'none' : `0 0 5px ${dotColor}`,
            }}
          />
          {statusLabel}
        </div>
        {lastRefreshed && (
          <span style={{ color: 'var(--color-text-dim)' }}>
            Last updated: {timeStr} · Refresh #{refreshCount}
          </span>
        )}
      </div>

      <div className="flex-center gap-sm" style={{ flexWrap: 'wrap' }}>
        {hasConfigurableInterval && (
          <label className="flex-center gap-xs" style={{ fontSize: '0.76rem' }}>
            <span className="text-dim">Interval:</span>
            <select
              aria-label="Auto-refresh interval"
              value={intervalSeconds ?? 0}
              onChange={(e) => onIntervalChange(Number(e.target.value) || 0)}
              style={{
                background: 'var(--color-bg-elevated)',
                border: '1px solid var(--color-border)',
                borderRadius: 'var(--radius-sm)',
                color: 'var(--color-text)',
                padding: '3px 8px',
                fontSize: '0.75rem',
                cursor: 'pointer',
              }}
            >
              {intervalOptions.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </label>
        )}
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          onClick={onTogglePause}
          disabled={loading || isAutoOff}
        >
          {refreshPaused ? '▶ Resume' : '⏸ Pause'}
        </button>
        <button
          type="button"
          className="btn btn-primary btn-sm"
          onClick={onRefresh}
          disabled={loading}
        >
          {loading ? '…' : '↻ Refresh'}
        </button>
      </div>
    </div>
  )
}
