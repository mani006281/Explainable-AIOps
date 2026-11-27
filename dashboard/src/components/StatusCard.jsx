export default function StatusCard({ title, icon, status, detail, metric, metricLabel, error, loading }) {
  const getStatusBadge = () => {
    if (loading) return <span className="badge badge-muted">Checking…</span>
    if (error)   return <span className="badge badge-danger">⚠ Offline</span>
    switch (status) {
      case 'ok':      return <span className="badge badge-success">✓ Online</span>
      case 'warning': return <span className="badge badge-warning">⚡ Warning</span>
      case 'error':   return <span className="badge badge-danger">✗ Error</span>
      default:        return <span className="badge badge-muted">Unknown</span>
    }
  }

  const getDotColor = () => {
    if (loading) return 'gray'
    if (error)   return 'red'
    switch (status) {
      case 'ok':      return 'green'
      case 'warning': return 'yellow'
      case 'error':   return 'red'
      default:        return 'gray'
    }
  }

  return (
    <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-sm)' }}>
      <div className="flex-between">
        <div className="flex-center gap-sm">
          <span style={{ fontSize: '1.1rem' }}>{icon}</span>
          <span className="card-title">{title}</span>
        </div>
        <span className={`pulse-dot ${getDotColor()}`} />
      </div>

      <div>{getStatusBadge()}</div>

      {metric !== undefined && !loading && !error && (
        <div>
          <div className="metric-value" style={{ fontSize: '1.4rem' }}>{metric}</div>
          {metricLabel && <div className="metric-label">{metricLabel}</div>}
        </div>
      )}

      {detail && !loading && (
        <div style={{ fontSize: '0.78rem', color: 'var(--color-text-muted)' }}>
          {detail}
        </div>
      )}

      {error && (
        <div style={{ fontSize: '0.78rem', color: 'var(--color-danger)' }}>
          {error}
        </div>
      )}
    </div>
  )
}
