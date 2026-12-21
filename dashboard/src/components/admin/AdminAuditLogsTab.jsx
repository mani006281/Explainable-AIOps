import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { fetchAdminAuditEvents } from '../../api/client'
import { useAuth } from '../../context/AuthContext'
import {
  ADMIN_FIELD_ERROR_STYLE,
  ADMIN_FIELD_LABEL_STYLE,
  ADMIN_INPUT_STYLE,
  ADMIN_PAGE_SIZE_OPTIONS,
  DEFAULT_ADMIN_PAGE_LIMIT,
  MAX_ADMIN_LIST_OFFSET,
  formatAdminApiError,
  formatUtcTimestamp,
  getRoleBadgeClass,
} from './adminUiUtils'

const AUDIT_ACTION_SUGGESTIONS = Object.freeze([
  'user_created',
  'user_profile_updated',
  'user_role_changed',
  'user_activated',
  'user_deactivated',
  'user_password_changed',
  'user_password_reset',
  'api_key_created',
  'api_key_revoked',
])

const AUDIT_ACTION_PATTERN = /^[A-Za-z0-9_.-]{2,64}$/
const AUDIT_TARGET_TYPE_PATTERN = /^[A-Za-z0-9_.-]{2,32}$/
const AUDIT_IDENTIFIER_PATTERN = /^[A-Za-z0-9_-]{3,64}$/

const REDACTED_KEY_PATTERN =
  /(password|passwd|passphrase|secret|api_key|raw_key|key_hash|private_key|signing_key|encryption_key|master_key|authorization|bearer|jwt|token|cookie|credential)/i
const SAFE_KEY_NAMES = new Set(['token_version', 'key_id', 'key_prefix'])

function sanitizeDetailsForRender(value, depth = 0) {
  if (depth > 5) return '[truncated]'
  if (value === null || value === undefined) return value
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeDetailsForRender(item, depth + 1))
  }
  if (typeof value === 'object') {
    const out = {}
    for (const [key, val] of Object.entries(value)) {
      if (!SAFE_KEY_NAMES.has(key) && REDACTED_KEY_PATTERN.test(key)) {
        out[key] = '[REDACTED]'
      } else {
        out[key] = sanitizeDetailsForRender(val, depth + 1)
      }
    }
    return out
  }
  return value
}

function summarizeDetails(details) {
  if (!details || typeof details !== 'object') return '—'
  const safe = sanitizeDetailsForRender(details)
  const entries = Object.entries(safe)
  if (entries.length === 0) return '—'
  return entries
    .slice(0, 3)
    .map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`)
    .join(', ')
}

const INITIAL_DRAFT_FILTERS = {
  action: '',
  target_type: '',
  target_id: '',
  actor_id: '',
}

export default function AdminAuditLogsTab() {
  const { isAdmin } = useAuth()

  const [draftFilters, setDraftFilters] = useState(INITIAL_DRAFT_FILTERS)
  const [filterErrors, setFilterErrors] = useState({})
  const [appliedFilters, setAppliedFilters] = useState(INITIAL_DRAFT_FILTERS)
  const [limit, setLimit] = useState(DEFAULT_ADMIN_PAGE_LIMIT)
  const [offset, setOffset] = useState(0)
  const [refreshNonce, setRefreshNonce] = useState(0)

  const [eventsData, setEventsData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [listError, setListError] = useState('')
  const [selectedEvent, setSelectedEvent] = useState(null)

  const mountedRef = useRef(true)
  const abortRef = useRef(null)
  const reqSeqRef = useRef(0)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      if (abortRef.current) {
        abortRef.current.abort()
        abortRef.current = null
      }
    }
  }, [])

  const loadAuditEvents = useCallback(async () => {
    if (!isAdmin) return

    if (abortRef.current) {
      abortRef.current.abort()
    }
    const controller = new AbortController()
    abortRef.current = controller
    const reqId = ++reqSeqRef.current

    setLoading(true)
    setListError('')

    try {
      const params = { limit, offset }
      if (appliedFilters.action) params.action = appliedFilters.action
      if (appliedFilters.target_type) params.target_type = appliedFilters.target_type
      if (appliedFilters.target_id) params.target_id = appliedFilters.target_id
      if (appliedFilters.actor_id) params.actor_id = appliedFilters.actor_id

      const res = await fetchAdminAuditEvents(params, { signal: controller.signal })
      if (!mountedRef.current || reqSeqRef.current !== reqId) return
      setEventsData(res)
    } catch (err) {
      if (!mountedRef.current || err?.name === 'AbortError' || reqSeqRef.current !== reqId) {
        return
      }
      setListError(formatAdminApiError(err, 'Failed to load administrative audit logs.'))
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null
      }
      if (mountedRef.current && reqSeqRef.current === reqId) {
        setLoading(false)
      }
    }
  }, [appliedFilters, isAdmin, limit, offset])

  useEffect(() => {
    if (refreshNonce >= 0) {
      loadAuditEvents()
    }
  }, [loadAuditEvents, refreshNonce])

  const events = useMemo(
    () => (Array.isArray(eventsData?.events) ? eventsData.events : []),
    [eventsData]
  )

  const sanitizedSelectedDetails = useMemo(() => {
    if (!selectedEvent || selectedEvent.details === null || selectedEvent.details === undefined) {
      return null
    }
    return sanitizeDetailsForRender(selectedEvent.details)
  }, [selectedEvent])

  const handleApplyFilters = (e) => {
    e.preventDefault()

    const action = draftFilters.action.trim()
    const targetType = draftFilters.target_type.trim()
    const targetId = draftFilters.target_id.trim()
    const actorId = draftFilters.actor_id.trim()
    const nextErrors = {}

    if (action && !AUDIT_ACTION_PATTERN.test(action)) {
      nextErrors.action = 'Action must be 2–64 characters (letters, digits, ".", "_", or "-").'
    }
    if (targetType && !AUDIT_TARGET_TYPE_PATTERN.test(targetType)) {
      nextErrors.target_type =
        'Target type must be 2–32 characters (letters, digits, ".", "_", or "-").'
    }
    if (targetId && !AUDIT_IDENTIFIER_PATTERN.test(targetId)) {
      nextErrors.target_id = 'Target ID must be 3–64 characters (letters, digits, "_" or "-").'
    }
    if (actorId && !AUDIT_IDENTIFIER_PATTERN.test(actorId)) {
      nextErrors.actor_id = 'Actor ID must be 3–64 characters (letters, digits, "_" or "-").'
    }

    if (Object.keys(nextErrors).length > 0) {
      setFilterErrors(nextErrors)
      return
    }

    setFilterErrors({})
    setSelectedEvent(null)
    setAppliedFilters({
      action,
      target_type: targetType,
      target_id: targetId,
      actor_id: actorId,
    })
    setOffset(0)
    setRefreshNonce((n) => n + 1)
  }

  const handleResetFilters = () => {
    setDraftFilters(INITIAL_DRAFT_FILTERS)
    setFilterErrors({})
    setSelectedEvent(null)
    setAppliedFilters(INITIAL_DRAFT_FILTERS)
    setOffset(0)
    setRefreshNonce((n) => n + 1)
  }

  const handleLimitChange = (nextLimit) => {
    const parsed = Number.parseInt(nextLimit, 10)
    if (Number.isInteger(parsed) && parsed >= 1 && parsed <= 500) {
      setSelectedEvent(null)
      setLimit(parsed)
      setOffset(0)
    }
  }

  const handleToggleEvent = (ev) => {
    setSelectedEvent((prev) => (prev?.audit_id === ev.audit_id ? null : ev))
  }

  const canGoPrev = offset > 0
  const canGoNext = events.length >= limit && offset + limit <= MAX_ADMIN_LIST_OFFSET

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
            <div className="flex-center gap-sm" style={{ flexWrap: 'wrap' }}>
              <h2 style={{ fontSize: '1.05rem' }}>Administrative Audit Trail</h2>
              <span className="badge badge-muted">Read-Only · Append-Only</span>
            </div>
            <p className="text-muted" style={{ fontSize: '0.78rem', marginTop: 2 }}>
              Sanitized administrative history for user and API-key operations (newest first).
              Events cannot be edited, deleted, or cleared.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => setRefreshNonce((n) => n + 1)}
            disabled={loading}
          >
            {loading ? 'Refreshing…' : '↻ Refresh'}
          </button>
        </div>

        {/* Server-supported Filter Form */}
        <form onSubmit={handleApplyFilters} noValidate className="mb-md">
          <div className="grid-4 mb-sm">
            <div>
              <label htmlFor="audit-filter-action" style={ADMIN_FIELD_LABEL_STYLE}>
                Action (Server Filter)
              </label>
              <input
                id="audit-filter-action"
                list="audit-action-suggestions"
                type="text"
                maxLength={64}
                placeholder="e.g. user_created"
                value={draftFilters.action}
                onChange={(e) => {
                  setDraftFilters((p) => ({ ...p, action: e.target.value }))
                  if (filterErrors.action) setFilterErrors((p) => ({ ...p, action: '' }))
                }}
                style={{
                  ...ADMIN_INPUT_STYLE,
                  borderColor: filterErrors.action ? 'var(--color-danger)' : 'var(--color-border)',
                }}
              />
              <datalist id="audit-action-suggestions">
                {AUDIT_ACTION_SUGGESTIONS.map((item) => (
                  <option key={item} value={item} />
                ))}
              </datalist>
              {filterErrors.action && (
                <div role="alert" style={ADMIN_FIELD_ERROR_STYLE}>
                  {filterErrors.action}
                </div>
              )}
            </div>

            <div>
              <label htmlFor="audit-filter-target-type" style={ADMIN_FIELD_LABEL_STYLE}>
                Target Type (Server Filter)
              </label>
              <select
                id="audit-filter-target-type"
                value={draftFilters.target_type}
                onChange={(e) => {
                  setDraftFilters((p) => ({ ...p, target_type: e.target.value }))
                  if (filterErrors.target_type) setFilterErrors((p) => ({ ...p, target_type: '' }))
                }}
                style={ADMIN_INPUT_STYLE}
              >
                <option value="">All target types</option>
                <option value="user">user</option>
                <option value="api_key">api_key</option>
              </select>
              {filterErrors.target_type && (
                <div role="alert" style={ADMIN_FIELD_ERROR_STYLE}>
                  {filterErrors.target_type}
                </div>
              )}
            </div>

            <div>
              <label htmlFor="audit-filter-target-id" style={ADMIN_FIELD_LABEL_STYLE}>
                Target ID (Server Filter)
              </label>
              <input
                id="audit-filter-target-id"
                type="text"
                maxLength={64}
                placeholder="e.g. USR-... or KEY-..."
                value={draftFilters.target_id}
                onChange={(e) => {
                  setDraftFilters((p) => ({ ...p, target_id: e.target.value }))
                  if (filterErrors.target_id) setFilterErrors((p) => ({ ...p, target_id: '' }))
                }}
                style={{
                  ...ADMIN_INPUT_STYLE,
                  borderColor: filterErrors.target_id
                    ? 'var(--color-danger)'
                    : 'var(--color-border)',
                }}
              />
              {filterErrors.target_id && (
                <div role="alert" style={ADMIN_FIELD_ERROR_STYLE}>
                  {filterErrors.target_id}
                </div>
              )}
            </div>

            <div>
              <label htmlFor="audit-filter-actor-id" style={ADMIN_FIELD_LABEL_STYLE}>
                Actor ID (Server Filter)
              </label>
              <input
                id="audit-filter-actor-id"
                type="text"
                maxLength={64}
                placeholder="e.g. USR-..."
                value={draftFilters.actor_id}
                onChange={(e) => {
                  setDraftFilters((p) => ({ ...p, actor_id: e.target.value }))
                  if (filterErrors.actor_id) setFilterErrors((p) => ({ ...p, actor_id: '' }))
                }}
                style={{
                  ...ADMIN_INPUT_STYLE,
                  borderColor: filterErrors.actor_id
                    ? 'var(--color-danger)'
                    : 'var(--color-border)',
                }}
              />
              {filterErrors.actor_id && (
                <div role="alert" style={ADMIN_FIELD_ERROR_STYLE}>
                  {filterErrors.actor_id}
                </div>
              )}
            </div>
          </div>

          <div
            className="flex-between"
            style={{ flexWrap: 'wrap', gap: 'var(--spacing-sm)' }}
          >
            <div className="flex gap-xs">
              <button type="submit" className="btn btn-primary btn-sm" disabled={loading}>
                Apply Filters
              </button>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={handleResetFilters}
                disabled={loading}
              >
                Reset
              </button>
            </div>

            <div className="flex-center gap-xs">
              <label
                htmlFor="audit-page-size"
                className="text-muted"
                style={{ fontSize: '0.76rem' }}
              >
                Page Size:
              </label>
              <select
                id="audit-page-size"
                value={limit}
                onChange={(e) => handleLimitChange(e.target.value)}
                style={{ ...ADMIN_INPUT_STYLE, width: 'auto', padding: '5px 10px' }}
              >
                {ADMIN_PAGE_SIZE_OPTIONS.map((size) => (
                  <option key={size} value={size}>
                    {size} per page
                  </option>
                ))}
              </select>
            </div>
          </div>
        </form>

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
        {loading && !eventsData ? (
          <div className="loading-state">
            <div className="spinner" aria-hidden="true" />
            <span>Loading audit events…</span>
          </div>
        ) : events.length === 0 ? (
          <div className="empty-state">
            <div className="empty-icon">📋</div>
            <p>No administrative audit events matched the selected filters.</p>
          </div>
        ) : (
          <div className="data-table-wrapper">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Event ID</th>
                  <th>Timestamp (UTC)</th>
                  <th>Action</th>
                  <th>Actor</th>
                  <th>Target</th>
                  <th>Metadata Summary</th>
                  <th>Inspect</th>
                </tr>
              </thead>
              <tbody>
                {events.map((ev) => {
                  const isSelected = selectedEvent?.audit_id === ev.audit_id
                  const detailRowId = `audit-event-detail-${ev.audit_id}`
                  return (
                    <Fragment key={ev.audit_id}>
                      <tr
                        className={isSelected ? 'row-selected' : undefined}
                        onClick={() => handleToggleEvent(ev)}
                      >
                        <td className="text-mono" style={{ fontSize: '0.74rem' }}>
                          {ev.audit_id}
                        </td>
                        <td
                          className="text-mono text-muted"
                          style={{ fontSize: '0.74rem', whiteSpace: 'nowrap' }}
                        >
                          {formatUtcTimestamp(ev.created_at)}
                        </td>
                        <td className="text-mono" style={{ fontWeight: 600, fontSize: '0.78rem' }}>
                          {ev.action}
                        </td>
                        <td>
                          <div className="flex-center gap-xs" style={{ flexWrap: 'wrap' }}>
                            <span className="text-mono" style={{ fontSize: '0.75rem' }}>
                              {ev.actor_id || 'System'}
                            </span>
                            {ev.actor_role && (
                              <span
                                className={`badge ${getRoleBadgeClass(ev.actor_role)}`}
                                style={{ fontSize: '0.66rem', padding: '1px 6px' }}
                              >
                                {ev.actor_role}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="text-mono" style={{ fontSize: '0.75rem' }}>
                          {ev.target_type}:{ev.target_id}
                        </td>
                        <td
                          className="text-mono text-muted"
                          style={{
                            fontSize: '0.73rem',
                            maxWidth: 280,
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                          }}
                        >
                          {summarizeDetails(ev.details)}
                        </td>
                        <td onClick={(e) => e.stopPropagation()}>
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            onClick={() => handleToggleEvent(ev)}
                            aria-expanded={isSelected}
                            aria-controls={isSelected ? detailRowId : undefined}
                            aria-label={
                              isSelected
                                ? `Collapse details for audit event ${ev.audit_id}`
                                : `Inspect details for audit event ${ev.audit_id}`
                            }
                          >
                            {isSelected ? 'Viewing' : 'Details'}
                          </button>
                        </td>
                      </tr>

                      {isSelected && (
                        <tr
                          id={detailRowId}
                          style={{
                            cursor: 'default',
                            background: 'var(--color-bg)',
                          }}
                        >
                          <td
                            colSpan={7}
                            style={{
                              padding: 'var(--spacing-md)',
                              whiteSpace: 'normal',
                              cursor: 'default',
                            }}
                          >
                            <section
                              aria-label={`Audit event ${selectedEvent.audit_id} details`}
                              style={{
                                background: 'var(--color-bg-card)',
                                border: '1px solid var(--color-border)',
                                borderRadius: 'var(--radius-sm)',
                                padding: 'var(--spacing-md)',
                              }}
                            >
                              <div
                                className="flex-between mb-md"
                                style={{ flexWrap: 'wrap', gap: 'var(--spacing-sm)' }}
                              >
                                <div style={{ minWidth: 0 }}>
                                  <h3
                                    style={{
                                      fontSize: '0.95rem',
                                      marginBottom: 2,
                                      wordBreak: 'break-word',
                                    }}
                                  >
                                    Audit Event:{' '}
                                    <span className="text-mono">{selectedEvent.audit_id}</span>
                                  </h3>
                                  <p className="text-muted" style={{ fontSize: '0.76rem' }}>
                                    Recorded at {formatUtcTimestamp(selectedEvent.created_at)} UTC
                                    (read-only)
                                  </p>
                                </div>
                                <button
                                  type="button"
                                  className="btn btn-ghost btn-sm"
                                  onClick={() => setSelectedEvent(null)}
                                >
                                  Close Details
                                </button>
                              </div>

                              <div
                                className="grid-4 mb-md"
                                style={{
                                  background: 'var(--color-bg)',
                                  border: '1px solid var(--color-border-soft)',
                                  borderRadius: 'var(--radius-sm)',
                                  padding: 'var(--spacing-sm) var(--spacing-md)',
                                  fontSize: '0.78rem',
                                }}
                              >
                                <div style={{ minWidth: 0, wordBreak: 'break-word' }}>
                                  <div className="text-dim">Action</div>
                                  <div className="text-mono" style={{ fontWeight: 600 }}>
                                    {selectedEvent.action}
                                  </div>
                                </div>
                                <div style={{ minWidth: 0, wordBreak: 'break-word' }}>
                                  <div className="text-dim">Actor</div>
                                  <div className="text-mono">
                                    {selectedEvent.actor_id || 'System'}
                                    {selectedEvent.actor_role
                                      ? ` (${selectedEvent.actor_role})`
                                      : ''}
                                  </div>
                                </div>
                                <div style={{ minWidth: 0, wordBreak: 'break-word' }}>
                                  <div className="text-dim">Target Type</div>
                                  <div className="text-mono">{selectedEvent.target_type}</div>
                                </div>
                                <div style={{ minWidth: 0, wordBreak: 'break-word' }}>
                                  <div className="text-dim">Target ID</div>
                                  <div className="text-mono">{selectedEvent.target_id}</div>
                                </div>
                              </div>

                              <div>
                                <div style={ADMIN_FIELD_LABEL_STYLE}>
                                  Sanitized Event Metadata
                                </div>
                                {sanitizedSelectedDetails ? (
                                  <pre
                                    style={{
                                      background: 'var(--color-bg)',
                                      border: '1px solid var(--color-border-soft)',
                                      borderRadius: 'var(--radius-sm)',
                                      padding: 'var(--spacing-md)',
                                      overflowX: 'auto',
                                      whiteSpace: 'pre-wrap',
                                      wordBreak: 'break-word',
                                      fontSize: '0.78rem',
                                      lineHeight: 1.5,
                                      color: 'var(--color-text)',
                                    }}
                                  >
                                    {JSON.stringify(sanitizedSelectedDetails, null, 2)}
                                  </pre>
                                ) : (
                                  <div className="text-dim" style={{ fontSize: '0.8rem' }}>
                                    No additional metadata recorded for this event.
                                  </div>
                                )}
                              </div>
                            </section>
                          </td>
                        </tr>
                      )}
                    </Fragment>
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
            Showing {events.length} event(s) · Offset {offset} · Limit {limit}
          </div>
          <div className="flex gap-xs">
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => {
                setSelectedEvent(null)
                setOffset((prev) => Math.max(0, prev - limit))
              }}
              disabled={loading || !canGoPrev}
            >
              ← Previous
            </button>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => {
                setSelectedEvent(null)
                setOffset((prev) => Math.min(MAX_ADMIN_LIST_OFFSET, prev + limit))
              }}
              disabled={loading || !canGoNext}
            >
              Next →
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
