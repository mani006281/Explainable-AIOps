import { useEffect, useRef, useState } from 'react'
import { useAuth } from '../context/AuthContext'
import '../styles/Sidebar.css'

const NAV_ITEMS = [
  { id: 'overview',       icon: '📊', label: 'Overview' },
  { id: 'anomaly',        icon: '🔍', label: 'Anomaly Monitor' },
  { id: 'incidents',      icon: '🚨', label: 'Incident History' },
  { id: 'explainability', icon: '🧠', label: 'Explainability' },
  { id: 'logs',           icon: '📜', label: 'Log Explorer' },
  { id: 'health',         icon: '💚', label: 'System Health' },
]

const ADMIN_NAV_ITEMS = [
  { id: 'admin',          icon: '🛡️', label: 'Admin Console' },
]

function getRoleBadgeClass(role) {
  switch (role) {
    case 'ADMIN':
      return 'badge-danger'
    case 'ANALYST':
      return 'badge-info'
    case 'VIEWER':
      return 'badge-muted'
    default:
      return 'badge-muted'
  }
}

export default function Sidebar({
  activePage,
  onNavigate,
  backendOnline,
  onOpenChangePassword,
}) {
  const { user, role, isAuthenticated, isAuthDisabled, isAdmin, logout } = useAuth()
  const [mobileOpen, setMobileOpen] = useState(false)
  const [signingOut, setSigningOut] = useState(false)
  const [logoutError, setLogoutError] = useState('')

  const mountedRef = useRef(true)
  const signingOutRef = useRef(false)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  const handleNav = (id) => {
    onNavigate(id)
    setMobileOpen(false)
  }

  const handleSignOut = async () => {
    if (signingOutRef.current || typeof logout !== 'function') return

    signingOutRef.current = true
    setSigningOut(true)
    setLogoutError('')

    try {
      await logout()
    } catch {
      if (mountedRef.current) {
        setLogoutError('Unable to complete sign out. Please try again.')
      }
    } finally {
      signingOutRef.current = false
      if (mountedRef.current) {
        setSigningOut(false)
      }
    }
  }

  const rawDisplayName = typeof user?.display_name === 'string' ? user.display_name.trim() : ''
  const rawUsername = typeof user?.username === 'string' ? user.username.trim() : ''
  const displayName = rawDisplayName || rawUsername || 'Operator'
  const showUsername = Boolean(rawUsername && rawUsername !== displayName)
  const verifiedRole =
    role === 'ADMIN' || role === 'ANALYST' || role === 'VIEWER' ? role : null
  const canChangePassword =
    isAuthenticated &&
    !isAuthDisabled &&
    Boolean(verifiedRole) &&
    typeof onOpenChangePassword === 'function'

  const handleOpenChangePassword = () => {
    if (!canChangePassword || signingOutRef.current) return
    setMobileOpen(false)
    onOpenChangePassword()
  }

  return (
    <>
      <button
        type="button"
        className="sidebar-mobile-toggle"
        onClick={() => setMobileOpen(o => !o)}
        aria-label={mobileOpen ? 'Close navigation menu' : 'Open navigation menu'}
        aria-expanded={mobileOpen}
      >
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
              type="button"
              className={`sidebar-nav-item${activePage === item.id ? ' active' : ''}`}
              onClick={() => handleNav(item.id)}
            >
              <span className="sidebar-nav-icon">{item.icon}</span>
              {item.label}
            </button>
          ))}
          {isAdmin && (
            <>
              <div className="sidebar-section-label">Administration</div>
              {ADMIN_NAV_ITEMS.map(item => (
                <button
                  key={item.id}
                  type="button"
                  className={`sidebar-nav-item${activePage === item.id ? ' active' : ''}`}
                  onClick={() => handleNav(item.id)}
                >
                  <span className="sidebar-nav-icon">{item.icon}</span>
                  {item.label}
                </button>
              ))}
            </>
          )}
        </nav>

        {/* Footer */}
        <div className="sidebar-footer">
          {isAuthenticated ? (
            <div
              style={{
                background: 'var(--color-bg-elevated)',
                border: '1px solid var(--color-border-soft)',
                borderRadius: 'var(--radius-sm)',
                padding: 'var(--spacing-sm)',
                marginBottom: 'var(--spacing-sm)',
              }}
            >
              <div
                style={{
                  display: 'flex',
                  alignItems: 'flex-start',
                  justifyContent: 'space-between',
                  gap: 'var(--spacing-xs)',
                  marginBottom: showUsername ? 2 : 'var(--spacing-sm)',
                }}
              >
                <span
                  style={{
                    color: 'var(--color-text)',
                    fontWeight: 600,
                    fontSize: '0.78rem',
                    lineHeight: 1.3,
                    minWidth: 0,
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                  }}
                  title={displayName}
                >
                  {displayName}
                </span>
                {verifiedRole && (
                  <span
                    className={`badge ${getRoleBadgeClass(verifiedRole)}`}
                    style={{ flexShrink: 0, fontSize: '0.66rem', padding: '1px 7px' }}
                  >
                    {verifiedRole}
                  </span>
                )}
              </div>

              {showUsername && (
                <div
                  className="text-mono"
                  style={{
                    fontSize: '0.69rem',
                    color: 'var(--color-text-muted)',
                    marginBottom: 'var(--spacing-sm)',
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                  }}
                  title={`@${rawUsername}`}
                >
                  @{rawUsername}
                </div>
              )}

              {logoutError && (
                <div
                  role="alert"
                  style={{
                    fontSize: '0.7rem',
                    color: 'var(--color-danger)',
                    marginBottom: 'var(--spacing-xs)',
                    lineHeight: 1.3,
                  }}
                >
                  {logoutError}
                </div>
              )}

              {canChangePassword && (
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={handleOpenChangePassword}
                  disabled={signingOut}
                  style={{
                    width: '100%',
                    justifyContent: 'center',
                    marginBottom: 'var(--spacing-xs)',
                  }}
                >
                  Change Password
                </button>
              )}

              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={handleSignOut}
                disabled={signingOut}
                aria-busy={signingOut}
                aria-label={signingOut ? 'Signing out' : 'Sign out'}
                style={{ width: '100%', justifyContent: 'center' }}
              >
                {signingOut ? 'Signing out…' : 'Sign Out'}
              </button>
            </div>
          ) : isAuthDisabled ? (
            <div style={{ marginBottom: 'var(--spacing-sm)' }}>
              <span className="badge badge-warning" style={{ fontSize: '0.68rem' }}>
                Auth Disabled · Dev Mode
              </span>
            </div>
          ) : null}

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
