import { useEffect, useState } from 'react'
import AdminApiKeysTab from '../components/admin/AdminApiKeysTab'
import AdminAuditLogsTab from '../components/admin/AdminAuditLogsTab'
import AdminUsersTab from '../components/admin/AdminUsersTab'
import { useAuth } from '../context/AuthContext'

const ADMIN_TABS = Object.freeze([
  { id: 'users', label: 'Users' },
  { id: 'api-keys', label: 'API Keys' },
  { id: 'audit-logs', label: 'Audit Logs' },
])

export default function AdminUsersPage() {
  const { isAdmin, isAuthenticated, isAuthDisabled, role } = useAuth()
  const [activeTab, setActiveTab] = useState('users')
  const [visitedTabs, setVisitedTabs] = useState(() => ({ users: true }))

  useEffect(() => {
    if (!isAdmin) {
      setActiveTab('users')
      setVisitedTabs({ users: true })
    }
  }, [isAdmin])

  const handleSelectTab = (tabId) => {
    if (!isAdmin) return
    setActiveTab(tabId)
    setVisitedTabs((prev) => (prev[tabId] ? prev : { ...prev, [tabId]: true }))
  }

  const handleTabKeyDown = (e, index) => {
    let nextIdx = null
    if (e.key === 'ArrowRight') {
      nextIdx = (index + 1) % ADMIN_TABS.length
    } else if (e.key === 'ArrowLeft') {
      nextIdx = (index - 1 + ADMIN_TABS.length) % ADMIN_TABS.length
    } else if (e.key === 'Home') {
      nextIdx = 0
    } else if (e.key === 'End') {
      nextIdx = ADMIN_TABS.length - 1
    }
    if (nextIdx !== null) {
      e.preventDefault()
      const nextTab = ADMIN_TABS[nextIdx]
      handleSelectTab(nextTab.id)
      const btn = document.getElementById(`admin-tab-${nextTab.id}`)
      btn?.focus()
    }
  }

  if (!isAdmin) {
    return (
      <div className="page-container">
        <div className="page-header">
          <h1>🛡️ Administration</h1>
          <p className="subtitle">Administrator-only operator, API-key, and audit console.</p>
        </div>

        <section className="card" role="alert">
          <div className="error-banner" style={{ marginBottom: 'var(--spacing-sm)' }}>
            <span aria-hidden="true">⚠</span>
            <span>
              Access Restricted: Administrator (ADMIN) authentication is required for the Admin
              console.
            </span>
          </div>
          <p className="text-muted" style={{ fontSize: '0.84rem' }}>
            {isAuthDisabled
              ? 'Admin management is disabled in AUTH_DISABLED development mode.'
              : !isAuthenticated
                ? 'Please sign in with an active ADMIN account.'
                : `Your current role (${role || 'unknown'}) does not have administrator permissions.`}
          </p>
        </section>
      </div>
    )
  }

  return (
    <div className="page-container">
      <div className="page-header">
        <h1>🛡️ Administration</h1>
        <p className="subtitle">
          Manage operator accounts, provision INGESTOR API keys, and inspect the read-only
          administrative audit trail.
        </p>
      </div>

      {/* Unified Admin Tab Bar */}
      <div
        role="tablist"
        aria-label="Administration sections"
        className="flex gap-xs mb-lg"
        style={{
          flexWrap: 'wrap',
          borderBottom: '1px solid var(--color-border-soft)',
          paddingBottom: 'var(--spacing-sm)',
        }}
      >
        {ADMIN_TABS.map((tab, index) => {
          const isSelected = activeTab === tab.id
          return (
            <button
              key={tab.id}
              id={`admin-tab-${tab.id}`}
              type="button"
              role="tab"
              aria-selected={isSelected}
              aria-controls={`admin-panel-${tab.id}`}
              tabIndex={isSelected ? 0 : -1}
              className={`btn btn-sm ${isSelected ? 'btn-primary' : 'btn-ghost'}`}
              onClick={() => handleSelectTab(tab.id)}
              onKeyDown={(e) => handleTabKeyDown(e, index)}
            >
              {tab.label}
            </button>
          )
        })}
      </div>

      {visitedTabs.users && (
        <div
          id="admin-panel-users"
          role="tabpanel"
          aria-labelledby="admin-tab-users"
          hidden={activeTab !== 'users'}
        >
          <AdminUsersTab />
        </div>
      )}

      {visitedTabs['api-keys'] && (
        <div
          id="admin-panel-api-keys"
          role="tabpanel"
          aria-labelledby="admin-tab-api-keys"
          hidden={activeTab !== 'api-keys'}
        >
          <AdminApiKeysTab isActiveTab={activeTab === 'api-keys'} />
        </div>
      )}

      {visitedTabs['audit-logs'] && (
        <div
          id="admin-panel-audit-logs"
          role="tabpanel"
          aria-labelledby="admin-tab-audit-logs"
          hidden={activeTab !== 'audit-logs'}
        >
          <AdminAuditLogsTab />
        </div>
      )}
    </div>
  )
}
