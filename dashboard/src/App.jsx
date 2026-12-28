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

const VALID_PAGES = Object.freeze([
  'overview',
  'anomaly',
  'incidents',
  'explainability',
  'logs',
  'health',
  'admin',
])
const INCIDENT_ID_PATTERN = /^[A-Za-z0-9_-]{3,64}$/

function normalizeValidIncidentId(rawId) {
  if (typeof rawId !== 'string') return null
  const cleaned = rawId.trim()
  if (!cleaned || cleaned.includes('\0') || !INCIDENT_ID_PATTERN.test(cleaned)) {
    return null
  }
  return cleaned
}

function readUrlNavigationState(isAdmin) {
  if (typeof window === 'undefined') {
    return {
      page: 'overview',
      incidentId: null,
      invalidIncidentError: null,
      hadInvalidParams: false,
    }
  }

  const params = new URLSearchParams(window.location.search)
  const rawPage = params.get('page')
  const rawIncidentId = params.get('incident_id')

  let hadInvalidParams = false
  let page = 'overview'
  if (rawPage !== null) {
    const trimmedPage = rawPage.trim().toLowerCase()
    if (VALID_PAGES.includes(trimmedPage) && (trimmedPage !== 'admin' || isAdmin)) {
      page = trimmedPage
    } else {
      hadInvalidParams = true
    }
  }

  let incidentId = null
  let invalidIncidentError = null
  if (rawIncidentId !== null) {
    const validId = normalizeValidIncidentId(rawIncidentId)
    if (rawPage === null || page === 'explainability') {
      page = 'explainability'
      if (validId) {
        incidentId = validId
      } else {
        hadInvalidParams = true
        invalidIncidentError =
          "Invalid incident_id query parameter in URL. Expected 3–64 alphanumeric, '-' or '_' characters."
      }
    } else {
      // incident_id is only supported when page=explainability
      hadInvalidParams = true
    }
  }

  return {
    page,
    incidentId,
    invalidIncidentError,
    hadInvalidParams,
  }
}

function buildUpdatedSearch({ page, incidentId }) {
  const params = new URLSearchParams(window.location.search)
  const safePage = VALID_PAGES.includes(page) ? page : 'overview'
  params.set('page', safePage)
  if (safePage === 'explainability' && incidentId) {
    params.set('incident_id', incidentId)
  } else {
    params.delete('incident_id')
  }
  const query = params.toString()
  return query ? `?${query}` : ''
}

function writeUrlNavigationState({ page, incidentId, mode = 'replace' }) {
  if (typeof window === 'undefined' || !window.history) return
  const nextSearch = buildUpdatedSearch({ page, incidentId })
  const currentSearch = window.location.search || ''
  if (nextSearch === currentSearch) return

  const nextUrl = `${window.location.pathname}${nextSearch}${window.location.hash || ''}`
  if (mode === 'push') {
    window.history.pushState({ page, incidentId: incidentId ?? null }, '', nextUrl)
  } else {
    window.history.replaceState({ page, incidentId: incidentId ?? null }, '', nextUrl)
  }
}

function AuthenticatedDashboard() {
  const { isAuthenticated, isAuthDisabled, isAdmin, role } = useAuth()
  const initialNavRef = useRef(null)
  if (initialNavRef.current === null) {
    initialNavRef.current = readUrlNavigationState(isAdmin)
  }

  const [activePage, setActivePage] = useState(initialNavRef.current.page)
  const [selectedIncident, setSelectedIncident] = useState(null)
  const [selectedIncidentId, setSelectedIncidentId] = useState(initialNavRef.current.incidentId)
  const [urlIncidentError, setUrlIncidentError] = useState(
    initialNavRef.current.invalidIncidentError
  )
  const [changePasswordOpen, setChangePasswordOpen] = useState(false)
  const [logExplorerState, setLogExplorerState] = useState(createInitialLogExplorerState)

  const canChangePassword =
    isAuthenticated && !isAuthDisabled && DASHBOARD_ROLES.includes(role)

  // Sanitize any invalid initial query parameters once on mount
  useEffect(() => {
    if (initialNavRef.current?.hadInvalidParams) {
      writeUrlNavigationState({
        page: initialNavRef.current.page,
        incidentId: initialNavRef.current.incidentId,
        mode: 'replace',
      })
    }
  }, [])

  useEffect(() => {
    if (!canChangePassword && changePasswordOpen) {
      setChangePasswordOpen(false)
    }
  }, [canChangePassword, changePasswordOpen])

  useEffect(() => {
    if (activePage === 'admin' && !isAdmin) {
      setActivePage('overview')
      setSelectedIncident(null)
      setSelectedIncidentId(null)
      setUrlIncidentError(null)
      writeUrlNavigationState({ page: 'overview', incidentId: null, mode: 'replace' })
    }
  }, [activePage, isAdmin])

  useEffect(() => {
    if (typeof window === 'undefined') return undefined

    const handlePopState = () => {
      const next = readUrlNavigationState(isAdmin)
      setActivePage(next.page)
      setSelectedIncidentId(next.incidentId)
      setSelectedIncident((prev) =>
        prev && next.incidentId && prev.incident_id === next.incidentId ? prev : null
      )
      setUrlIncidentError(next.invalidIncidentError)
      if (next.hadInvalidParams) {
        writeUrlNavigationState({
          page: next.page,
          incidentId: next.incidentId,
          mode: 'replace',
        })
      }
    }

    window.addEventListener('popstate', handlePopState)
    return () => {
      window.removeEventListener('popstate', handlePopState)
    }
  }, [isAdmin])

  const dashboardData = useDashboardData()

  const backendOnline = !!dashboardData.health && !dashboardData.healthError

  const handleSelectIncident = useCallback((incident) => {
    const validId = normalizeValidIncidentId(incident?.incident_id)
    setUrlIncidentError(null)
    setSelectedIncident(incident ?? null)
    setSelectedIncidentId(validId)
    setActivePage('explainability')
    writeUrlNavigationState({
      page: 'explainability',
      incidentId: validId,
      mode: 'push',
    })
  }, [])

  const handleExplainabilitySelectId = useCallback((nextId, { historyMode = 'push' } = {}) => {
    const validId = normalizeValidIncidentId(nextId)
    setUrlIncidentError(null)
    setSelectedIncident((prev) =>
      prev && validId && prev.incident_id === validId ? prev : null
    )
    setSelectedIncidentId(validId)
    writeUrlNavigationState({
      page: 'explainability',
      incidentId: validId,
      mode: historyMode === 'replace' ? 'replace' : 'push',
    })
  }, [])

  const handleClearUrlIncidentError = useCallback(() => {
    setUrlIncidentError(null)
  }, [])

  const handlePivotToLogs = useCallback((pivot) => {
    setLogExplorerState((prev) => createPivotLogExplorerState(pivot, prev))
    setSelectedIncident(null)
    setSelectedIncidentId(null)
    setUrlIncidentError(null)
    setActivePage('logs')
    writeUrlNavigationState({ page: 'logs', incidentId: null, mode: 'push' })
  }, [])

  const handleNavigate = useCallback(
    (page) => {
      const normalized = typeof page === 'string' ? page.trim().toLowerCase() : 'overview'
      const safePage =
        VALID_PAGES.includes(normalized) && (normalized !== 'admin' || isAdmin)
          ? normalized
          : 'overview'

      if (safePage !== 'explainability') {
        setSelectedIncident(null)
        setSelectedIncidentId(null)
        setUrlIncidentError(null)
      }
      setActivePage(safePage)
      writeUrlNavigationState({
        page: safePage,
        incidentId: safePage === 'explainability' ? selectedIncidentId : null,
        mode: 'push',
      })
    },
    [isAdmin, selectedIncidentId]
  )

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
            selectedIncidentId={selectedIncidentId}
            initialUrlIncidentError={urlIncidentError}
            onSelectIncidentId={handleExplainabilitySelectId}
            onClearUrlIncidentError={handleClearUrlIncidentError}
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
