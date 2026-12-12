import { useState } from 'react'
import '../styles/Sidebar.css'

const NAV_ITEMS = [
  { id: 'overview',       icon: '📊', label: 'Overview' },
  { id: 'anomaly',        icon: '🔍', label: 'Anomaly Monitor' },
  { id: 'incidents',      icon: '🚨', label: 'Incident History' },
  { id: 'explainability', icon: '🧠', label: 'Explainability' },
  { id: 'logs',           icon: '📜', label: 'Log Explorer' },
  { id: 'health',         icon: '💚', label: 'System Health' },
]

export default function Sidebar({ activePage, onNavigate, backendOnline }) {
  const [mobileOpen, setMobileOpen] = useState(false)

  const handleNav = (id) => {
    onNavigate(id)
    setMobileOpen(false)
  }

  return (
    <>
      <button className="sidebar-mobile-toggle" onClick={() => setMobileOpen(o => !o)}>
        {mobileOpen ? '✕' : '☰'}
      </button>

      <aside className={`sidebar${mobileOpen ? ' open' : ''}`}>
        {/* Logo */}
        <div className="sidebar-logo">
          <div className="sidebar-logo-title">
            <span>⚡</span>
            <span>Explainable AIOps</span>
          </div>
          <div className="sidebar-logo-sub">E-Commerce Monitor</div>
        </div>

        {/* Navigation */}
        <nav className="sidebar-nav">
          <div className="sidebar-section-label">Dashboard</div>
          {NAV_ITEMS.map(item => (
            <button
              key={item.id}
              className={`sidebar-nav-item${activePage === item.id ? ' active' : ''}`}
              onClick={() => handleNav(item.id)}
            >
              <span className="sidebar-nav-icon">{item.icon}</span>
              {item.label}
            </button>
          ))}
        </nav>

        {/* Footer */}
        <div className="sidebar-footer">
          <div>
            <span
              className="sidebar-status-dot"
              style={{ background: backendOnline ? 'var(--color-success)' : 'var(--color-danger)' }}
            />
            Backend: {backendOnline ? 'Online' : 'Offline'}
          </div>
          <div style={{ marginTop: 6, color: 'var(--color-text-dim)' }}>
            Refresh: every 5s
          </div>
        </div>
      </aside>
    </>
  )
}
