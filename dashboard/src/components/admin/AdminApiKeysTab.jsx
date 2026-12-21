import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { fetchAdminApiKeys, revokeAdminApiKey } from '../../api/client'
import { useAuth } from '../../context/AuthContext'
import AdminApiKeyCreateModal from './AdminApiKeyCreateModal'
import {
  ADMIN_FIELD_LABEL_STYLE,
  ADMIN_INPUT_STYLE,
  ADMIN_PAGE_SIZE_OPTIONS,
  DEFAULT_ADMIN_PAGE_LIMIT,
  MAX_ADMIN_LIST_OFFSET,
  formatAdminApiError,
  formatUtcTimestamp,
} from './adminUiUtils'

function isExpiredTimestamp(expiresAt) {
  if (!expiresAt) return false
  const parsed = new Date(expiresAt)
  return !Number.isNaN(parsed.getTime()) && parsed.getTime() <= Date.now()
}

export default function AdminApiKeysTab({ isActiveTab = true }) {
  const { isAdmin } = useAuth()

  const [statusFilter, setStatusFilter] = useState('all') // 'all' | 'active' | 'revoked'
  const [searchText, setSearchText] = useState('')
  const [limit, setLimit] = useState(DEFAULT_ADMIN_PAGE_LIMIT)
  const [offset, setOffset] = useState(0)
  const [refreshNonce, setRefreshNonce] = useState(0)

  const [keysData, setKeysData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [listError, setListError] = useState('')

  const [createOpen, setCreateOpen] = useState(false)
  const [pendingRevokeKey, setPendingRevokeKey] = useState(null)
  const [revoking, setRevoking] = useState(false)
  const [actionError, setActionError] = useState('')
  const [actionSuccess, setActionSuccess] = useState('')

  const mountedRef = useRef(true)
  const listAbortRef = useRef(null)
  const listReqSeqRef = useRef(0)
  const revokeAbortRef = useRef(null)
  const revokingRef = useRef(false)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      if (listAbortRef.current) {
        listAbortRef.current.abort()
        listAbortRef.current = null
      }
      if (revokeAbortRef.current) {
        revokeAbortRef.current.abort()
        revokeAbortRef.current = null
      }
    }
  }, [])

  useEffect(() => {
    if (!isActiveTab) {
      setPendingRevokeKey(null)
    }
  }, [isActiveTab])

  const loadApiKeys = useCallback(async () => {
    if (!isAdmin) return

    if (listAbortRef.current) {
      listAbortRef.current.abort()
    }
    const controller = new AbortController()
    listAbortRef.current = controller
    const reqId = ++listReqSeqRef.current

    setLoading(true)
    setListError('')

    try {
      const res = await fetchAdminApiKeys(
        {
          include_inactive: statusFilter !== 'active',
          limit,
          offset,
        },
        { signal: controller.signal }
      )
      if (!mountedRef.current || listReqSeqRef.current !== reqId) return
      setKeysData(res)
    } catch (err) {
      if (!mountedRef.current || err?.name === 'AbortError' || listReqSeqRef.current !== reqId) {
        return
      }
      setListError(formatAdminApiError(err, 'Failed to load API keys.'))
    } finally {
      if (listAbortRef.current === controller) {
        listAbortRef.current = null
      }
      if (mountedRef.current && listReqSeqRef.current === reqId) {
        setLoading(false)
      }
    }
  }, [isAdmin, limit, offset, statusFilter])

  useEffect(() => {
    if (refreshNonce >= 0) {
      loadApiKeys()
    }
  }, [loadApiKeys, refreshNonce])

  const rawKeys = useMemo(
    () => (Array.isArray(keysData?.api_keys) ? keysData.api_keys : []),
    [keysData]
  )

  const filteredKeys = useMemo(() => {
    const query = searchText.trim().toLowerCase()
    return rawKeys.filter((item) => {
      if (statusFilter === 'revoked' && item.is_active) {
        return false
      }
      if (!query) return true
      return (
        String(item.key_id || '').toLowerCase().includes(query) ||
        String(item.name || '').toLowerCase().includes(query) ||
        String(item.key_prefix || '').toLowerCase().includes(query) ||
        String(item.created_by || '').toLowerCase().includes(query)
      )
    })
  }, [rawKeys, searchText, statusFilter])

  const canGoPrev = offset > 0
  const canGoNext = rawKeys.length >= limit && offset + limit <= MAX_ADMIN_LIST_OFFSET

  const handleStatusFilterChange = (nextStatus) => {
    setStatusFilter(nextStatus)
    setOffset(0)
  }

  const handleLimitChange = (nextLimit) => {
    const parsed = Number.parseInt(nextLimit, 10)
    if (Number.isInteger(parsed) && parsed >= 1 && parsed <= 500) {
      setLimit(parsed)
      setOffset(0)
    }
  }

  const handleConfirmRevoke = async () => {
    if (revokingRef.current || !isAdmin || !pendingRevokeKey?.key_id) return

    const target = pendingRevokeKey
    if (revokeAbortRef.current) {
      revokeAbortRef.current.abort()
    }
    const controller = new AbortController()
    revokeAbortRef.current = controller

    revokingRef.current = true
    setRevoking(true)
    setActionError('')
    setActionSuccess('')

    try {
      const res = await revokeAdminApiKey(target.key_id, { signal: controller.signal })
      if (!mountedRef.current) return
      setPendingRevokeKey(null)
      setActionSuccess(res?.message || `API key ${target.key_id} revoked.`)
      setRefreshNonce((n) => n + 1)
    } catch (err) {
      if (!mountedRef.current || err?.name === 'AbortError') return
      setPendingRevokeKey(null)
      setActionError(formatAdminApiError(err, 'Unable to revoke API key.'))
    } finally {
      if (revokeAbortRef.current === controller) {
        revokeAbortRef.current = null
      }
      revokingRef.current = false
      if (mountedRef.current) {
        setRevoking(false)
      }
    }
  }

  if (!isAdmin) {
    return null
  }

  return (
    <div className="flex-col gap-lg">
      <div className="card">
        <div
          className="flex-between mb-md"
          style={{ flexWrap: 'wrap', gap: 'var(--spacing-sm)' }}
        >
          <div>
            <h2 style={{ fontSize: '1.05rem', marginBottom: 2 }}>INGESTOR API Keys</h2>
            <p className="text-muted" style={{ fontSize: '0.78rem' }}>
              Provision and revoke scoped <span className="text-mono">INGESTOR</span> keys for
              automated log ingestion. Plaintext keys are only returned once at creation.
            </p>
          </div>
          <div className="flex gap-sm">
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setRefreshNonce((n) => n + 1)}
              disabled={loading || revoking}
            >
              {loading ? 'Refreshing…' : '↻ Refresh'}
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => {
                setActionError('')
                setActionSuccess('')
                setCreateOpen(true)
              }}
              disabled={revoking}
            >
              + Create API Key
            </button>
          </div>
        </div>

        {actionError && (
          <div className="error-banner" role="alert" aria-live="assertive">
            <span aria-hidden="true">⚠</span>
            <span>{actionError}</span>
          </div>
        )}

        {actionSuccess && (
          <div
            role="status"
            aria-live="polite"
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 'var(--spacing-sm)',
              padding: 'var(--spacing-sm) var(--spacing-md)',
              background: 'rgba(34, 197, 94, 0.1)',
              border: '1px solid rgba(34, 197, 94, 0.3)',
              borderRadius: 'var(--radius-sm)',
              color: 'var(--color-success)',
              fontSize: '0.82rem',
              marginBottom: 'var(--spacing-md)',
            }}
          >
            <span>✓ {actionSuccess}</span>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setActionSuccess('')}
              aria-label="Dismiss notification"
            >
              ✕
            </button>
          </div>
        )}

        {pendingRevokeKey && (
          <div
            role="region"
            aria-label="Confirm API key revocation"
            className="mb-md"
            style={{
              padding: 'var(--spacing-md)',
              background: 'rgba(239, 68, 68, 0.08)',
              border: '1px solid rgba(239, 68, 68, 0.35)',
              borderRadius: 'var(--radius-sm)',
            }}
          >
            <div
              style={{
                fontSize: '0.84rem',
                fontWeight: 600,
                color: 'var(--color-danger)',
                marginBottom: 4,
              }}
            >
              Confirm Revocation: {pendingRevokeKey.name} ({pendingRevokeKey.key_id})
            </div>
            <p className="text-muted" style={{ fontSize: '0.78rem', marginBottom: 10 }}>
              Revoking prefix <span className="text-mono">{pendingRevokeKey.key_prefix}</span>{' '}
              immediately invalidates automated log ingestion clients using this key. This cannot
              be undone.
            </p>
            <div className="flex gap-xs">
              <button
                type="button"
                className="btn btn-sm"
                style={{ background: 'var(--color-danger)', color: '#fff' }}
                onClick={handleConfirmRevoke}
                disabled={revoking}
                aria-busy={revoking}
              >
                {revoking ? 'Revoking…' : 'Confirm Revoke'}
              </button>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setPendingRevokeKey(null)}
                disabled={revoking}
              >
                Cancel
              </button>
            </div>
          </div>
        )}

        {/* Filters */}
        <div className="grid-3 mb-md">
          <div>
            <label htmlFor="admin-apikeys-search" style={ADMIN_FIELD_LABEL_STYLE}>
              Search Loaded Page
            </label>
            <input
              id="admin-apikeys-search"
              type="text"
              placeholder="Filter by key ID, name, prefix, or creator…"
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
              style={ADMIN_INPUT_STYLE}
            />
          </div>

          <div>
            <label htmlFor="admin-apikeys-status-filter" style={ADMIN_FIELD_LABEL_STYLE}>
              Key Status
            </label>
            <select
              id="admin-apikeys-status-filter"
              value={statusFilter}
              onChange={(e) => handleStatusFilterChange(e.target.value)}
              style={ADMIN_INPUT_STYLE}
            >
              <option value="all">All (Active &amp; Revoked)</option>
              <option value="active">Active Only (Server)</option>
              <option value="revoked">Revoked Only (Page Filter)</option>
            </select>
          </div>

          <div>
            <label htmlFor="admin-apikeys-page-size" style={ADMIN_FIELD_LABEL_STYLE}>
              Page Size
            </label>
            <select
              id="admin-apikeys-page-size"
              value={limit}
              onChange={(e) => handleLimitChange(e.target.value)}
              style={ADMIN_INPUT_STYLE}
            >
              {ADMIN_PAGE_SIZE_OPTIONS.map((size) => (
                <option key={size} value={size}>
                  {size} per page
                </option>
              ))}
            </select>
          </div>
        </div>

        {listError && (
          <div className="error-banner" role="alert">
            <span aria-hidden="true">⚠</span>
            <span style={{ flex: 1 }}>{listError}</span>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setRefreshNonce((n) => n + 1)}
            >
              Retry
            </button>
          </div>
        )}

        {/* Table */}
        {loading && !keysData ? (
          <div className="loading-state">
            <div className="spinner" aria-hidden="true" />
            <span>Loading API keys…</span>
          </div>
        ) : filteredKeys.length === 0 ? (
          <div className="empty-state">
            <div className="empty-icon">🔑</div>
            <p>
              {rawKeys.length === 0
                ? 'No API keys have been provisioned yet.'
                : 'No API keys on this page match your search or status filter.'}
            </p>
          </div>
        ) : (
          <div className="data-table-wrapper">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Key ID</th>
                  <th>Name</th>
                  <th>Prefix</th>
                  <th>Role</th>
                  <th>Created By</th>
                  <th>Created (UTC)</th>
                  <th>Expires (UTC)</th>
                  <th>Last Used (UTC)</th>
                  <th>Status</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {filteredKeys.map((item) => {
                  const expired = item.is_active && isExpiredTimestamp(item.expires_at)
                  return (
                    <tr key={item.key_id}>
                      <td className="text-mono" style={{ fontSize: '0.75rem' }}>
                        {item.key_id}
                      </td>
                      <td style={{ fontWeight: 600 }}>{item.name}</td>
                      <td className="text-mono" style={{ fontSize: '0.76rem' }}>
                        {item.key_prefix}
                      </td>
                      <td>
                        <span className="badge badge-info">{item.role}</span>
                      </td>
                      <td className="text-mono text-muted" style={{ fontSize: '0.75rem' }}>
                        {item.created_by || '—'}
                      </td>
                      <td
                        className="text-mono text-muted"
                        style={{ fontSize: '0.74rem', whiteSpace: 'nowrap' }}
                      >
                        {formatUtcTimestamp(item.created_at)}
                      </td>
                      <td
                        className="text-mono text-muted"
                        style={{ fontSize: '0.74rem', whiteSpace: 'nowrap' }}
                      >
                        {item.expires_at ? formatUtcTimestamp(item.expires_at) : 'Never'}
                      </td>
                      <td
                        className="text-mono text-muted"
                        style={{ fontSize: '0.74rem', whiteSpace: 'nowrap' }}
                      >
                        {item.last_used_at ? formatUtcTimestamp(item.last_used_at) : 'Never'}
                      </td>
                      <td>
                        {!item.is_active ? (
                          <span className="badge badge-muted">Revoked</span>
                        ) : expired ? (
                          <span className="badge badge-warning">Expired</span>
                        ) : (
                          <span className="badge badge-success">Active</span>
                        )}
                      </td>
                      <td>
                        {item.is_active ? (
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            style={{
                              color: 'var(--color-danger)',
                              borderColor: 'rgba(239, 68, 68, 0.35)',
                            }}
                            onClick={() => {
                              setActionError('')
                              setActionSuccess('')
                              setPendingRevokeKey(item)
                            }}
                            disabled={revoking}
                            aria-label={`Revoke API key ${item.name}`}
                          >
                            Revoke
                          </button>
                        ) : (
                          <span className="text-dim" style={{ fontSize: '0.75rem' }}>
                            Revoked
                          </span>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}

        {/* Pagination */}
        <div
          className="flex-between mt-md"
          style={{ flexWrap: 'wrap', gap: 'var(--spacing-sm)' }}
        >
          <div className="text-muted" style={{ fontSize: '0.78rem' }}>
            Showing {filteredKeys.length} of {rawKeys.length} loaded key(s) · Offset {offset} ·
            Limit {limit}
          </div>
          <div className="flex gap-xs">
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setOffset((prev) => Math.max(0, prev - limit))}
              disabled={loading || !canGoPrev}
            >
              ← Previous
            </button>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setOffset((prev) => Math.min(MAX_ADMIN_LIST_OFFSET, prev + limit))}
              disabled={loading || !canGoNext}
            >
              Next →
            </button>
          </div>
        </div>
      </div>

      <AdminApiKeyCreateModal
        isOpen={createOpen}
        isAdmin={isAdmin}
        isActiveTab={isActiveTab}
        onClose={() => setCreateOpen(false)}
        onCreated={() => {
          setOffset(0)
          setRefreshNonce((n) => n + 1)
        }}
      />
    </div>
  )
}
