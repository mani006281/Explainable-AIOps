export default function RefreshBar({ lastRefreshed, refreshPaused, refreshCount, onRefresh, onTogglePause, loading }) {
  const timeStr = lastRefreshed
    ? lastRefreshed.toLocaleTimeString('en-IN', { hour12: true })
    : '—'

  return (
    <div className="flex-between" style={{
      background: 'var(--color-bg-card)',
      border: '1px solid var(--color-border-soft)',
      borderRadius: 'var(--radius-sm)',
      padding: '8px 16px',
      marginBottom: 'var(--spacing-lg)',
      fontSize: '0.78rem',
      color: 'var(--color-text-muted)',
    }}>
      <div className="flex-center gap-md">
        <div className="flex-center gap-xs">
          <span
            style={{
              width: 7, height: 7, borderRadius: '50%', display: 'inline-block', flexShrink: 0,
              background: refreshPaused ? 'var(--color-warning)' : 'var(--color-success)',
              boxShadow: refreshPaused ? '0 0 5px var(--color-warning)' : '0 0 5px var(--color-success)',
            }}
          />
          {refreshPaused ? 'Auto-refresh paused' : 'Auto-refresh every 5s'}
        </div>
        {lastRefreshed && (
          <span style={{ color: 'var(--color-text-dim)' }}>
            Last updated: {timeStr} · Refresh #{refreshCount}
          </span>
        )}
      </div>

      <div className="flex-center gap-sm">
        <button className="btn btn-ghost btn-sm" onClick={onTogglePause} disabled={loading}>
          {refreshPaused ? '▶ Resume' : '⏸ Pause'}
        </button>
        <button className="btn btn-primary btn-sm" onClick={onRefresh} disabled={loading}>
          {loading ? '…' : '↻ Refresh'}
        </button>
      </div>
    </div>
  )
}
