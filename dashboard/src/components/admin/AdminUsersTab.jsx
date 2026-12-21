import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { fetchAdminUserDetail, fetchAdminUsers } from '../../api/client'
import { useAuth } from '../../context/AuthContext'
import AdminUserCreateModal from './AdminUserCreateModal'
import AdminUserDetailPanel from './AdminUserDetailPanel'
import {
  ADMIN_FIELD_LABEL_STYLE,
  ADMIN_INPUT_STYLE,
  ADMIN_PAGE_SIZE_OPTIONS,
  ADMIN_ROLE_OPTIONS,
  DEFAULT_ADMIN_PAGE_LIMIT,
  MAX_ADMIN_LIST_OFFSET,
  formatAdminApiError,
  formatUtcTimestamp,
  getRoleBadgeClass,
} from './adminUiUtils'

export default function AdminUsersTab() {
  const { isAdmin, user: currentUser } = useAuth()

  const [roleFilter, setRoleFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('all') // 'all' | 'active' | 'inactive'
  const [searchText, setSearchText] = useState('')
  const [limit, setLimit] = useState(DEFAULT_ADMIN_PAGE_LIMIT)
  const [offset, setOffset] = useState(0)
  const [refreshNonce, setRefreshNonce] = useState(0)

  const [usersData, setUsersData] = useState(null)
  const [listLoading, setListLoading] = useState(true)
  const [listError, setListError] = useState('')

  const [selectedUserId, setSelectedUserId] = useState(null)
  const [selectedUser, setSelectedUser] = useState(null)
  const [detailLoading, setDetailLoading] = useState(false)
  const [detailError, setDetailError] = useState('')

  const [createOpen, setCreateOpen] = useState(false)
  const [bannerMessage, setBannerMessage] = useState('')

  const mountedRef = useRef(true)
  const listAbortRef = useRef(null)
  const listReqSeqRef = useRef(0)
  const detailAbortRef = useRef(null)
  const detailReqSeqRef = useRef(0)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      if (listAbortRef.current) {
        listAbortRef.current.abort()
        listAbortRef.current = null
      }
      if (detailAbortRef.current) {
        detailAbortRef.current.abort()
        detailAbortRef.current = null
      }
    }
  }, [])

  const loadUsers = useCallback(async () => {
    if (!isAdmin) return

    if (listAbortRef.current) {
      listAbortRef.current.abort()
    }
    const controller = new AbortController()
    listAbortRef.current = controller
    const reqId = ++listReqSeqRef.current

    setListLoading(true)
    setListError('')

    try {
      const params = {
        include_inactive: statusFilter !== 'active',
        limit,
        offset,
      }
      if (roleFilter) {
        params.role = roleFilter
      }
      const res = await fetchAdminUsers(params, { signal: controller.signal })
      if (!mountedRef.current || listReqSeqRef.current !== reqId) return
      setUsersData(res)
    } catch (err) {
      if (!mountedRef.current || err?.name === 'AbortError' || listReqSeqRef.current !== reqId) {
        return
      }
      setListError(formatAdminApiError(err, 'Failed to load operator accounts.'))
    } finally {
      if (listAbortRef.current === controller) {
        listAbortRef.current = null
      }
      if (mountedRef.current && listReqSeqRef.current === reqId) {
        setListLoading(false)
      }
    }
  }, [isAdmin, limit, offset, roleFilter, statusFilter])

  useEffect(() => {
    if (refreshNonce >= 0) {
      loadUsers()
    }
  }, [loadUsers, refreshNonce])

  const loadUserDetail = useCallback(
    async (userId) => {
      if (!isAdmin || !userId) return

      if (detailAbortRef.current) {
        detailAbortRef.current.abort()
      }
      const controller = new AbortController()
      detailAbortRef.current = controller
      const reqId = ++detailReqSeqRef.current

      setDetailLoading(true)
      setDetailError('')

      try {
        const res = await fetchAdminUserDetail(userId, { signal: controller.signal })
        if (!mountedRef.current || detailReqSeqRef.current !== reqId) return
        setSelectedUser(res?.user ?? null)
      } catch (err) {
        if (
          !mountedRef.current ||
          err?.name === 'AbortError' ||
          detailReqSeqRef.current !== reqId
        ) {
          return
        }
        if (err?.status === 404) {
          setSelectedUser(null)
        }
        setDetailError(formatAdminApiError(err, 'Failed to load operator details.'))
      } finally {
        if (detailAbortRef.current === controller) {
          detailAbortRef.current = null
        }
        if (mountedRef.current && detailReqSeqRef.current === reqId) {
          setDetailLoading(false)
        }
      }
    },
    [isAdmin]
  )

  const handleSelectUser = (userRecord) => {
    if (!userRecord?.user_id) return
    setSelectedUserId(userRecord.user_id)
    setSelectedUser(userRecord)
    loadUserDetail(userRecord.user_id)
  }

  const rawUsers = useMemo(
    () => (Array.isArray(usersData?.users) ? usersData.users : []),
    [usersData]
  )

  const filteredUsers = useMemo(() => {
    const query = searchText.trim().toLowerCase()
    return rawUsers.filter((item) => {
      if (statusFilter === 'inactive' && item.is_active) {
        return false
      }
      if (!query) return true
      return (
        String(item.user_id || '').toLowerCase().includes(query) ||
        String(item.username || '').toLowerCase().includes(query) ||
        String(item.display_name || '').toLowerCase().includes(query)
      )
    })
  }, [rawUsers, searchText, statusFilter])

  const handleRoleFilterChange = (nextRole) => {
    setRoleFilter(nextRole)
    setOffset(0)
  }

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

  const canGoPrev = offset > 0
  const canGoNext =
    rawUsers.length >= limit && offset + limit <= MAX_ADMIN_LIST_OFFSET

  const handlePrevPage = () => {
    if (!canGoPrev) return
    setOffset((prev) => Math.max(0, prev - limit))
  }

  const handleNextPage = () => {
    if (!canGoNext) return
    setOffset((prev) => Math.min(MAX_ADMIN_LIST_OFFSET, prev + limit))
  }

  const handleCreated = (createdResponse) => {
    const created = createdResponse?.user
    if (created?.user_id) {
      setSelectedUserId(created.user_id)
      setSelectedUser(created)
      setDetailError('')
    }
    setBannerMessage(
      createdResponse?.message ||
        (created?.username
          ? `Created operator account @${created.username}.`
          : 'Operator account created.')
    )
    setOffset(0)
    setRefreshNonce((n) => n + 1)
  }

  const handleUserMutated = (mutationResponse) => {
    if (mutationResponse?.user) {
      setSelectedUser(mutationResponse.user)
    }
    setRefreshNonce((n) => n + 1)
    if (selectedUserId) {
      loadUserDetail(selectedUserId)
    }
  }

  if (!isAdmin) {
    return null
  }

  return (
    <div className="flex-col gap-lg">
      {/* Top Toolbar */}
      <div className="card">
        <div
          className="flex-between mb-md"
          style={{ flexWrap: 'wrap', gap: 'var(--spacing-sm)' }}
        >
          <div>
            <h2 style={{ fontSize: '1.05rem', marginBottom: 2 }}>Operator Accounts</h2>
            <p className="text-muted" style={{ fontSize: '0.78rem' }}>
              List, filter, provision, and manage AIOps dashboard operator accounts.
            </p>
          </div>
          <div className="flex gap-sm">
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setRefreshNonce((n) => n + 1)}
              disabled={listLoading}
            >
              {listLoading ? 'Refreshing…' : '↻ Refresh'}
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => {
                setBannerMessage('')
                setCreateOpen(true)
              }}
            >
              + Create User
            </button>
          </div>
        </div>

        {bannerMessage && (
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
            <span>✓ {bannerMessage}</span>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setBannerMessage('')}
              aria-label="Dismiss notification"
            >
              ✕
            </button>
          </div>
        )}

        {/* Filters */}
        <div className="grid-4 mb-md">
          <div>
            <label htmlFor="admin-users-search" style={ADMIN_FIELD_LABEL_STYLE}>
              Search Loaded Page
            </label>
            <input
              id="admin-users-search"
              type="text"
              placeholder="Filter by user ID, username, display name…"
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
              style={ADMIN_INPUT_STYLE}
            />
          </div>

          <div>
            <label htmlFor="admin-users-role-filter" style={ADMIN_FIELD_LABEL_STYLE}>
              Role Filter (Server)
            </label>
            <select
              id="admin-users-role-filter"
              value={roleFilter}
              onChange={(e) => handleRoleFilterChange(e.target.value)}
              style={ADMIN_INPUT_STYLE}
            >
              <option value="">All roles</option>
              {ADMIN_ROLE_OPTIONS.map((opt) => (
                <option key={opt} value={opt}>
                  {opt}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="admin-users-status-filter" style={ADMIN_FIELD_LABEL_STYLE}>
              Account Status
            </label>
            <select
              id="admin-users-status-filter"
              value={statusFilter}
              onChange={(e) => handleStatusFilterChange(e.target.value)}
              style={ADMIN_INPUT_STYLE}
            >
              <option value="all">All (Active & Inactive)</option>
              <option value="active">Active Only (Server)</option>
              <option value="inactive">Inactive Only (Page Filter)</option>
            </select>
          </div>

          <div>
            <label htmlFor="admin-users-page-size" style={ADMIN_FIELD_LABEL_STYLE}>
              Page Size
            </label>
            <select
              id="admin-users-page-size"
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

        {/* Table States */}
        {listLoading && !usersData ? (
          <div className="loading-state">
            <div className="spinner" aria-hidden="true" />
            <span>Loading operator accounts…</span>
          </div>
        ) : filteredUsers.length === 0 ? (
          <div className="empty-state">
            <div className="empty-icon">🔍</div>
            <p>
              {rawUsers.length === 0
                ? 'No operator accounts matched the selected backend filters.'
                : 'No operator accounts on this page match your search or status filter.'}
            </p>
          </div>
        ) : (
          <div className="data-table-wrapper">
            <table className="data-table">
              <thead>
                <tr>
                  <th>User ID</th>
                  <th>Username</th>
                  <th>Display Name</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Created (UTC)</th>
                  <th>Last Login (UTC)</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {filteredUsers.map((item) => {
                  const isSelected = selectedUserId === item.user_id
                  return (
                    <tr
                      key={item.user_id}
                      className={isSelected ? 'row-selected' : undefined}
                      onClick={() => handleSelectUser(item)}
                    >
                      <td className="text-mono" style={{ fontSize: '0.75rem' }}>
                        {item.user_id}
                      </td>
                      <td className="text-mono" style={{ fontWeight: 600 }}>
                        @{item.username}
                      </td>
                      <td>{item.display_name}</td>
                      <td>
                        <span className={`badge ${getRoleBadgeClass(item.role)}`}>
                          {item.role}
                        </span>
                      </td>
                      <td>
                        <span
                          className={`badge ${item.is_active ? 'badge-success' : 'badge-muted'}`}
                        >
                          {item.is_active ? 'Active' : 'Inactive'}
                        </span>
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
                        {formatUtcTimestamp(item.last_login_at)}
                      </td>
                      <td onClick={(e) => e.stopPropagation()}>
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          onClick={() => handleSelectUser(item)}
                          aria-label={`Manage operator ${item.username}`}
                        >
                          {isSelected ? 'Selected' : 'Manage'}
                        </button>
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
            Showing {filteredUsers.length} of {rawUsers.length} loaded record(s) · Offset {offset} ·
            Limit {limit}
          </div>
          <div className="flex gap-xs">
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={handlePrevPage}
              disabled={listLoading || !canGoPrev}
            >
              ← Previous
            </button>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={handleNextPage}
              disabled={listLoading || !canGoNext}
            >
              Next →
            </button>
          </div>
        </div>
      </div>

      {/* Selected User Detail & Management */}
      <AdminUserDetailPanel
        selectedUser={selectedUser}
        selectedUserId={selectedUserId}
        detailLoading={detailLoading}
        detailError={detailError}
        currentUserId={currentUser?.user_id ?? null}
        isAdmin={isAdmin}
        onRetryDetail={selectedUserId ? () => loadUserDetail(selectedUserId) : undefined}
        onUserMutated={handleUserMutated}
      />

      <AdminUserCreateModal
        isOpen={createOpen}
        isAdmin={isAdmin}
        onClose={() => setCreateOpen(false)}
        onCreated={handleCreated}
      />
    </div>
  )
}
