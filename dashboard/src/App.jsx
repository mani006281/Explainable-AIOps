import { useCallback, useEffect, useRef, useState } from 'react'
import Sidebar from './components/Sidebar'
import OverviewPage from './pages/OverviewPage'
import AnomalyMonitorPage from './pages/AnomalyMonitorPage'
import IncidentsPage from './pages/IncidentsPage'
import ExplainabilityPage from './pages/ExplainabilityPage'
import LogExplorerPage, {
  createInitialLogExplorerState,
  createPivotLogExplorerState,
} from './pages/LogExplorerPage'
import SystemHealthPage from './pages/SystemHealthPage'
import AdminUsersPage from './pages/AdminUsersPage'
import LoginPage from './pages/LoginPage'
import ChangePasswordModal from './components/ChangePasswordModal'
import { AUTH_STATES, DASHBOARD_ROLES, useAuth } from './context/AuthContext'
import { useDashboardData } from './hooks/useDashboardData'

function AuthenticatedDashboard() {
  const { isAuthenticated, isAuthDisabled, isAdmin, role } = useAuth()
  const [activePage, setActivePage] = useState('overview')
  const [selectedIncident, setSelectedIncident] = useState(null)
  const [changePasswordOpen, setChangePasswordOpen] = useState(false)
  const [logExplorerState, setLogExplorerState] = useState(createInitialLogExplorerState)

  const canChangePassword =
    isAuthenticated && !isAuthDisabled && DASHBOARD_ROLES.includes(role)

  useEffect(() => {
    if (!canChangePassword && changePasswordOpen) {
      setChangePasswordOpen(false)
    }
  }, [canChangePassword, changePasswordOpen])

  useEffect(() => {
    if (activePage === 'admin' && !isAdmin) {
      setActivePage('overview')
    }
  }, [activePage, isAdmin])

  const dashboardData = useDashboardData()

  const backendOnline = !!dashboardData.health && !dashboardData.healthError

  const handleSelectIncident = (incident) => {
    setSelectedIncident(incident)
    setActivePage('explainability')
  }

  const handlePivotToLogs = useCallback((pivot) => {
    setLogExplorerState((prev) => createPivotLogExplorerState(pivot, prev))
    setActivePage('logs')
  }, [])

  const handleNavigate = (page) => {
    setActivePage(page)
  }

  const renderPage = () => {
    switch (activePage) {
      case 'overview':
        return <OverviewPage data={dashboardData} onNavigate={handleNavigate} />
      case 'anomaly':
        return <AnomalyMonitorPage data={dashboardData} />
      case 'incidents':
        return (
          <IncidentsPage
            data={dashboardData}
            onSelectIncident={handleSelectIncident}
            onPivotToLogs={handlePivotToLogs}
          />
        )
      case 'explainability':
        return (
          <ExplainabilityPage
            data={dashboardData}
            preSelectedIncident={selectedIncident}
            onPivotToLogs={handlePivotToLogs}
          />
        )
      case 'logs':
        return (
          <LogExplorerPage
            persistedState={logExplorerState}
            onPersistedStateChange={setLogExplorerState}
          />
        )
      case 'health':
        return <SystemHealthPage data={dashboardData} />
      case 'admin':
        return isAdmin ? (
          <AdminUsersPage />
        ) : (
          <OverviewPage data={dashboardData} onNavigate={handleNavigate} />
        )
      default:
        return <OverviewPage data={dashboardData} onNavigate={handleNavigate} />
    }
  }

  const handleOpenChangePassword = useCallback(() => {
    if (canChangePassword) {
      setChangePasswordOpen(true)
    }
  }, [canChangePassword])

  const handleCloseChangePassword = useCallback(() => {
    setChangePasswordOpen(false)
  }, [])

  return (
    <div className="app-layout">
      <Sidebar
        activePage={activePage}
        onNavigate={handleNavigate}
        backendOnline={backendOnline}
        onOpenChangePassword={canChangePassword ? handleOpenChangePassword : undefined}
      />
      <main className="main-content">
        {renderPage()}
      </main>
      {canChangePassword && changePasswordOpen && (
        <ChangePasswordModal isOpen onClose={handleCloseChangePassword} />
      )}
    </div>
  )
}

export default function App() {
  const { status, error, retryBootstrap } = useAuth()
  const [retrying, setRetrying] = useState(false)
  const retryingRef = useRef(false)
  const mountedRef = useRef(true)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  const handleRetry = async () => {
    if (retryingRef.current || status === AUTH_STATES.INITIALIZING) {
      return
    }
    retryingRef.current = true
    setRetrying(true)
    try {
      await retryBootstrap()
    } finally {
      retryingRef.current = false
      if (mountedRef.current) {
        setRetrying(false)
      }
    }
  }

  if (status === AUTH_STATES.INITIALIZING) {
    return (
      <main
        style={{
          minHeight: '100vh',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          padding: 'var(--spacing-lg)',
          background: 'var(--color-bg)',
        }}
      >
        <section
          className="card"
          aria-live="polite"
          style={{ width: '100%', maxWidth: 420 }}
        >
          <div className="loading-state">
            <div className="spinner" aria-hidden="true" />
            <span>Checking authentication status…</span>
          </div>
        </section>
      </main>
    )
  }

  if (status === AUTH_STATES.UNAUTHENTICATED) {
    return <LoginPage />
  }

  if (status === AUTH_STATES.AUTHENTICATED || status === AUTH_STATES.AUTH_DISABLED) {
    return <AuthenticatedDashboard />
  }

  return (
    <main
      style={{
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: 'var(--spacing-lg)',
        background: 'var(--color-bg)',
      }}
    >
      <section
        className="card"
        role="alert"
        aria-labelledby="auth-error-heading"
        style={{ width: '100%', maxWidth: 480, padding: 'var(--spacing-xl)' }}
      >
        <div className="mb-md">
          <div className="flex-center gap-sm mb-sm">
            <span aria-hidden="true" style={{ fontSize: '1.25rem' }}>⚡</span>
            <span style={{ fontWeight: 700, fontSize: '0.95rem', color: 'var(--color-text)' }}>
              Explainable AIOps
            </span>
          </div>
          <h1 id="auth-error-heading" style={{ fontSize: '1.25rem', marginBottom: 'var(--spacing-xs)' }}>
            Authentication Service Unavailable
          </h1>
          <p className="text-muted" style={{ fontSize: '0.84rem', lineHeight: 1.5 }}>
            Unable to verify session or backend authentication status. Dashboard access is paused
            until connectivity recovers.
          </p>
        </div>

        <div className="error-banner">
          <span aria-hidden="true">⚠</span>
          <span>{error || 'Unable to verify authentication status.'}</span>
        </div>

        <button
          type="button"
          className="btn btn-primary"
          onClick={handleRetry}
          disabled={retrying}
          aria-busy={retrying}
        >
          {retrying ? 'Retrying…' : '↻ Retry Connection'}
        </button>
      </section>
    </main>
  )
}
