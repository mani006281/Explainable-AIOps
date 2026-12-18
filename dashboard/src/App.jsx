import { useEffect, useRef, useState } from 'react'
import Sidebar from './components/Sidebar'
import OverviewPage from './pages/OverviewPage'
import AnomalyMonitorPage from './pages/AnomalyMonitorPage'
import IncidentsPage from './pages/IncidentsPage'
import ExplainabilityPage from './pages/ExplainabilityPage'
import LogExplorerPage from './pages/LogExplorerPage'
import SystemHealthPage from './pages/SystemHealthPage'
import LoginPage from './pages/LoginPage'
import { AUTH_STATES, useAuth } from './context/AuthContext'
import { useDashboardData } from './hooks/useDashboardData'

function AuthenticatedDashboard() {
  const [activePage, setActivePage] = useState('overview')
  const [selectedIncident, setSelectedIncident] = useState(null)

  const dashboardData = useDashboardData()

  const backendOnline = !!dashboardData.health && !dashboardData.healthError

  const handleSelectIncident = (incident) => {
    setSelectedIncident(incident)
    setActivePage('explainability')
  }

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
        return <IncidentsPage data={dashboardData} onSelectIncident={handleSelectIncident} />
      case 'explainability':
        return <ExplainabilityPage data={dashboardData} preSelectedIncident={selectedIncident} />
      case 'logs':
        return <LogExplorerPage />
      case 'health':
        return <SystemHealthPage data={dashboardData} />
      default:
        return <OverviewPage data={dashboardData} onNavigate={handleNavigate} />
    }
  }

  return (
    <div className="app-layout">
      <Sidebar
        activePage={activePage}
        onNavigate={handleNavigate}
        backendOnline={backendOnline}
      />
      <main className="main-content">
        {renderPage()}
      </main>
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
