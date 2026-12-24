import { useEffect, useRef, useState } from 'react'
import { fetchIncidentDetail, parseApiError, updateIncidentStatus } from '../api/client'
import { useAuth } from '../context/AuthContext'

const MAX_NOTE_LENGTH = 500

const ALLOWED_TRANSITIONS = {
  Open: ['Acknowledged', 'Resolved'],
  Acknowledged: ['Resolved'],
  Resolved: [],
}

function getStatusBadgeClass(status) {
  switch (status) {
    case 'Open':
      return 'badge-danger'
    case 'Acknowledged':
      return 'badge-warning'
    case 'Resolved':
      return 'badge-success'
    default:
      return 'badge-muted'
  }
}

function getEventTypeBadgeClass(eventType) {
  switch (eventType) {
    case 'incident_created':
      return 'badge-info'
    case 'status_changed':
      return 'badge-primary'
    case 'triage_updated':
      return 'badge-accent'
    default:
      return 'badge-muted'
  }
}

function getEventCardModifierClass(eventType) {
  switch (eventType) {
    case 'triage_updated':
      return 'audit-event-card--triage'
    case 'incident_created':
      return 'audit-event-card--created'
    case 'status_changed':
    default:
      return 'audit-event-card--status'
  }
}

function formatTimestampUtc(ts) {
  if (!ts) return '—'
  try {
    const d = new Date(ts)
    if (Number.isNaN(d.getTime())) return String(ts)
    return `${d.toLocaleString('en-IN', {
      timeZone: 'UTC',
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    })} UTC`
  } catch {
    return String(ts)
  }
}

function formatDetailError(err, fallback) {
  const status = err?.status
  const raw = err?.message || fallback

  if (status === 401) {
    return 'Session expired or unauthorized (401). Please sign in again.'
  }
  if (status === 403) {
    return 'Insufficient permissions (403): access to incident details was denied.'
  }
  if (status === 404) {
    return `Incident not found or unavailable in persistent storage (404): ${raw}`
  }
  if (status === 503) {
    return `PostgreSQL database unavailable (503): ${raw}`
  }
  if (status === 400) {
    return `Invalid incident request (400): ${raw}`
  }
  return raw
}

function formatUpdateError(err, fallback) {
  const status = err?.status
  const raw = err?.message || fallback

  if (status === 401) {
    return 'Session expired or unauthorized (401). Please sign in again.'
  }
  if (status === 403) {
    return 'Insufficient permissions (403): ANALYST or ADMIN role is required to update incident status.'
  }
  if (status === 409) {
    return `Status conflict (409): ${raw} Refreshing current incident state.`
  }
  if (status === 404) {
    return `Incident not found or unavailable in persistent storage (404): ${raw}`
  }
  if (status === 503) {
    return `PostgreSQL database unavailable (503): ${raw}`
  }
  if (status === 400 || status === 422) {
    return `Validation error (${status}): ${raw}`
  }
  return raw
}

function getActorRoleBadgeClass(actorRole) {
  switch (String(actorRole || '').toUpperCase()) {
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

export default function IncidentLifecyclePanel({
  incidentId,
  incident = null,
  detail: externalDetail = undefined,
  loadingDetail: externalLoadingDetail = false,
  detailError: externalDetailError = null,
  onRefreshDetail,
  onUpdated,
}) {
  const { canManageIncidents, isAuthenticated, isAuthDisabled } = useAuth()
  const usesExternalDetail = typeof onRefreshDetail === 'function' || externalDetail !== undefined

  const rawId = incidentId !== undefined ? incidentId : incident?.incident_id
  const normalizedId = typeof rawId === 'string'
    ? rawId.trim() || null
    : rawId != null
      ? String(rawId).trim() || null
      : null

  const [internalDetail, setInternalDetail] = useState(null)
  const [internalLoadingDetail, setInternalLoadingDetail] = useState(false)
  const [internalDetailError, setInternalDetailError] = useState(null)
  const [refreshNonce, setRefreshNonce] = useState(0)

  const detail = usesExternalDetail ? (externalDetail ?? null) : internalDetail
  const loadingDetail = usesExternalDetail ? Boolean(externalLoadingDetail) : internalLoadingDetail
  const detailError = usesExternalDetail ? (externalDetailError ?? null) : internalDetailError

  const [note, setNote] = useState('')
  const [pendingStatus, setPendingStatus] = useState(null)
  const [submitting, setSubmitting] = useState(false)
  const [actionError, setActionError] = useState(null)
  const [actionSuccess, setActionSuccess] = useState(null)

  const activeIdRef = useRef(normalizedId)
  const patchControllerRef = useRef(null)
  activeIdRef.current = normalizedId

  useEffect(() => {
    if (!usesExternalDetail) {
      setInternalDetail(null)
      setInternalDetailError(null)
    }
    setNote('')
    setPendingStatus(null)
    setSubmitting(false)
    setActionError(null)
    setActionSuccess(null)
  }, [normalizedId, usesExternalDetail])

  useEffect(() => {
    if (usesExternalDetail) {
      return undefined
    }
    if (!normalizedId) {
      setInternalDetail(null)
      setInternalDetailError(null)
      setInternalLoadingDetail(false)
      return undefined
    }

    const controller = new AbortController()
    let active = true

    setInternalLoadingDetail(true)
    setInternalDetailError(null)

    fetchIncidentDetail(normalizedId, { signal: controller.signal })
      .then((res) => {
        if (!active) return
        setInternalDetail(res?.incident ?? null)
        setInternalDetailError(null)
        setInternalLoadingDetail(false)
      })
      .catch(async (err) => {
        if (!active || err?.name === 'AbortError') return
        const message = err?.status
          ? formatDetailError(err, 'Failed to load incident details.')
          : await parseApiError(err, 'Failed to load incident details.')
        if (!active) return
        setInternalDetailError(message)
        setInternalLoadingDetail(false)
      })

    return () => {
      active = false
      controller.abort()
    }
  }, [normalizedId, refreshNonce, usesExternalDetail])

  useEffect(() => {
    return () => {
      if (patchControllerRef.current) {
        patchControllerRef.current.abort()
        patchControllerRef.current = null
      }
    }
  }, [normalizedId])

  const handleRefreshDetail = () => {
    if (!normalizedId || loadingDetail) return
    setActionError(null)
    if (usesExternalDetail && typeof onRefreshDetail === 'function') {
      onRefreshDetail()
    } else {
      setRefreshNonce((n) => n + 1)
    }
  }

  const handleRequestTransition = (targetStatus) => {
    if (!canManageIncidents || submitting || isNonPersistent) return
    setActionError(null)
    setActionSuccess(null)
    setPendingStatus(targetStatus)
  }

  const handleCancelConfirmation = () => {
    if (submitting) return
    setPendingStatus(null)
  }

  const handleConfirmUpdate = async () => {
    if (!canManageIncidents || !normalizedId || !pendingStatus || submitting || isNonPersistent) return

    const trimmedNote = note.trim()
    if (trimmedNote.length > MAX_NOTE_LENGTH) {
      setActionError(`Operator note must not exceed ${MAX_NOTE_LENGTH} characters.`)
      return
    }

    if (patchControllerRef.current) {
      patchControllerRef.current.abort()
    }
    const controller = new AbortController()
    patchControllerRef.current = controller

    const targetIncidentId = normalizedId
    const targetStatus = pendingStatus

    setSubmitting(true)
    setActionError(null)
    setActionSuccess(null)

    try {
      const payload = { status: targetStatus }
      if (trimmedNote) {
        payload.description = trimmedNote
      }

      const res = await updateIncidentStatus(targetIncidentId, payload, {
        signal: controller.signal,
      })

      if (activeIdRef.current !== targetIncidentId || controller.signal.aborted) {
        return
      }

      const updatedIncident = res?.incident ?? null
      if (!usesExternalDetail && updatedIncident) {
        setInternalDetail(updatedIncident)
      }
      if (!usesExternalDetail) {
        setInternalDetailError(null)
      }
      setPendingStatus(null)
      setNote('')
      setActionSuccess(
        res?.message || `Incident ${targetIncidentId} updated to ${targetStatus}.`
      )
      setSubmitting(false)

      if (typeof onUpdated === 'function' && updatedIncident) {
        onUpdated(updatedIncident, { refreshDetail: true })
      }
    } catch (err) {
      if (err?.name === 'AbortError' || activeIdRef.current !== targetIncidentId) {
        return
      }

      const friendly = err?.status
        ? formatUpdateError(err, 'Failed to update incident status.')
        : await parseApiError(err, 'Failed to update incident status.')

      setActionError(friendly)
      setPendingStatus(null)
      setSubmitting(false)

      if (err?.status === 409) {
        if (usesExternalDetail && typeof onRefreshDetail === 'function') {
          onRefreshDetail()
        } else {
          setRefreshNonce((n) => n + 1)
        }
      }
    } finally {
      if (patchControllerRef.current === controller) {
        patchControllerRef.current = null
      }
    }
  }

  if (!normalizedId) {
    return (
      <div className="card mb-lg">
        <div className="section-title">Incident Lifecycle &amp; Audit Timeline</div>
        <div className="empty-state">
          <div className="empty-icon">🛡️</div>
          <p>Select a persisted incident to manage its lifecycle status and inspect audit events.</p>
        </div>
      </div>
    )
  }

  const activeIncident = detail ?? incident ?? null
  const currentStatus = activeIncident?.status ?? null
  const allowedNextStatuses = currentStatus ? (ALLOWED_TRANSITIONS[currentStatus] ?? []) : []
  const isNonPersistent =
    detail?.persisted === false ||
    incident?.persisted === false ||
    detail?.storage_backend === 'memory_fallback' ||
    incident?.storage_backend === 'memory_fallback'
  const events = Array.isArray(detail?.events) ? detail.events : []
  const remainingChars = MAX_NOTE_LENGTH - note.length
  const actionsDisabled = !canManageIncidents || submitting || loadingDetail || isNonPersistent || !currentStatus

  return (
    <div className="card mb-lg">
      {/* Header */}
      <div
        className="mb-md"
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 'var(--spacing-sm)',
        }}
      >
        <div>
          <div className="section-title" style={{ marginBottom: 4, paddingBottom: 0, borderBottom: 'none' }}>
            Incident Lifecycle &amp; Audit Timeline
          </div>
          <div style={{ fontSize: '0.78rem', color: 'var(--color-text-muted)' }}>
            {canManageIncidents ? 'Manage status transitions for ' : 'Inspect lifecycle history for '}
            <code style={{ color: 'var(--color-info)' }}>{normalizedId}</code>
          </div>
        </div>

        <div className="flex-center gap-sm" style={{ flexWrap: 'wrap' }}>
          {currentStatus && (
            <span className={`badge ${getStatusBadgeClass(currentStatus)}`}>
              Status: {currentStatus}
            </span>
          )}
          {isAuthenticated && !canManageIncidents && (
            <span className="badge badge-muted">Read-Only</span>
          )}
          {isAuthDisabled && (
            <span className="badge badge-warning">Dev Mode</span>
          )}
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={handleRefreshDetail}
            disabled={loadingDetail || submitting}
          >
            {loadingDetail ? 'Refreshing…' : '↻ Refresh Detail'}
          </button>
        </div>
      </div>

      {/* Non-persistent storage protection notice */}
      {isNonPersistent && (
        <div
          className="mb-md"
          role="status"
          style={{
            padding: 'var(--spacing-sm) var(--spacing-md)',
            borderRadius: 'var(--radius-sm)',
            background: 'rgba(245,158,11,0.1)',
            border: '1px solid rgba(245,158,11,0.3)',
            color: 'var(--color-warning)',
            fontSize: '0.8rem',
          }}
        >
          <strong>⚠ Storage Protection:</strong> This incident was recorded in{' '}
          <code>memory_fallback</code> (<code>persisted: false</code>). Lifecycle status
          transitions and persistent audit events require PostgreSQL persistence and are disabled.
        </div>
      )}

      {/* Detail & Action Feedback Banners */}
      {detailError && (
        <div className="error-banner" role="alert">
          <span>⚠ {detailError}</span>
        </div>
      )}

      {actionError && (
        <div className="error-banner" role="alert">
          <span>⚠ {actionError}</span>
        </div>
      )}

      {actionSuccess && (
        <div
          className="mb-md"
          role="status"
          style={{
            padding: 'var(--spacing-sm) var(--spacing-md)',
            borderRadius: 'var(--radius-sm)',
            background: 'rgba(34,197,94,0.12)',
            border: '1px solid rgba(34,197,94,0.3)',
            color: 'var(--color-success)',
            fontSize: '0.82rem',
            fontWeight: 500,
          }}
        >
          ✓ {actionSuccess}
        </div>
      )}

      {/* Lifecycle Metadata Summary */}
      {activeIncident && (
        <div
          className="grid-3 mb-md"
          style={{
            padding: 'var(--spacing-sm) var(--spacing-md)',
            background: 'var(--color-bg-elevated)',
            borderRadius: 'var(--radius-sm)',
            border: '1px solid var(--color-border-soft)',
            fontSize: '0.78rem',
          }}
        >
          <div>
            <span className="text-dim">Last Updated: </span>
            <span className="text-mono" style={{ color: 'var(--color-text-muted)' }}>
              {formatTimestampUtc(activeIncident.updated_at)}
            </span>
          </div>
          <div>
            <span className="text-dim">Storage Backend: </span>
            <span className="badge badge-muted">
              {activeIncident.storage_backend || (activeIncident.persisted === false ? 'memory_fallback' : 'postgresql')}
            </span>
          </div>
          <div>
            <span className="text-dim">Audit Events: </span>
            <strong style={{ color: 'var(--color-text)' }}>
              {detail ? events.length : '—'}
            </strong>
          </div>
        </div>
      )}

      {/* Operator Controls (role-gated via AuthContext) */}
      {canManageIncidents ? (
        <div
          className="mb-lg"
          style={{
            padding: 'var(--spacing-md)',
            background: 'var(--color-bg-elevated)',
            borderRadius: 'var(--radius-sm)',
            border: '1px solid var(--color-border-soft)',
          }}
        >
          <div className="mb-sm">
            <div className="flex-between" style={{ marginBottom: 6, flexWrap: 'wrap', gap: 'var(--spacing-xs)' }}>
              <label
                htmlFor="incident-lifecycle-note"
                style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--color-text-muted)' }}
              >
                Operator Investigation Note (optional)
              </label>
              <span
                className="text-mono"
                style={{
                  fontSize: '0.74rem',
                  color: remainingChars <= 50 ? 'var(--color-warning)' : 'var(--color-text-dim)',
                }}
              >
                {note.length}/{MAX_NOTE_LENGTH} ({remainingChars} remaining)
              </span>
            </div>
            <textarea
              id="incident-lifecycle-note"
              rows={3}
              maxLength={MAX_NOTE_LENGTH}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              disabled={submitting || isNonPersistent}
              placeholder="Record triage findings, root-cause leads, or mitigation actions (max 500 characters)…"
              style={{
                width: '100%',
                resize: 'vertical',
                background: 'var(--color-bg)',
                border: '1px solid var(--color-border)',
                borderRadius: 'var(--radius-sm)',
                color: 'var(--color-text)',
                padding: '8px 10px',
                fontSize: '0.82rem',
                fontFamily: 'var(--font-sans)',
              }}
            />
          </div>

          {/* Status Transition Buttons */}
          {currentStatus === 'Resolved' ? (
            <div style={{ fontSize: '0.8rem', color: 'var(--color-success)' }}>
              ✓ This incident is <strong>Resolved</strong>. No further lifecycle transitions are permitted.
            </div>
          ) : allowedNextStatuses.length > 0 ? (
            <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 'var(--spacing-sm)' }}>
              <span style={{ fontSize: '0.78rem', color: 'var(--color-text-muted)' }}>
                Transition status:
              </span>
              {allowedNextStatuses.map((targetStatus) => (
                <button
                  key={targetStatus}
                  type="button"
                  className={targetStatus === 'Resolved' ? 'btn btn-primary btn-sm' : 'btn btn-ghost btn-sm'}
                  disabled={actionsDisabled}
                  onClick={() => handleRequestTransition(targetStatus)}
                  aria-label={`Transition incident ${normalizedId} to ${targetStatus}`}
                >
                  {targetStatus === 'Acknowledged' ? 'Acknowledge Incident' : 'Resolve Incident'}
                </button>
              ))}
            </div>
          ) : (
            !loadingDetail && (
              <div style={{ fontSize: '0.78rem', color: 'var(--color-text-dim)' }}>
                No lifecycle transitions available for current state.
              </div>
            )
          )}

          {/* Confirmation Bar */}
          {pendingStatus && !isNonPersistent && (
            <div
              className="mt-md"
              role="region"
              aria-label="Confirm status transition"
              style={{
                padding: 'var(--spacing-sm) var(--spacing-md)',
                borderRadius: 'var(--radius-sm)',
                background: 'rgba(99,102,241,0.1)',
                border: '1px solid rgba(99,102,241,0.35)',
                display: 'flex',
                flexWrap: 'wrap',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 'var(--spacing-sm)',
              }}
            >
              <div style={{ fontSize: '0.8rem', color: 'var(--color-text)' }}>
                Confirm transition from <strong>{currentStatus}</strong> to{' '}
                <strong>{pendingStatus}</strong>
                {note.trim() ? ' with your operator note?' : ' without an operator note?'}
              </div>
              <div className="flex-center gap-sm">
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={handleCancelConfirmation}
                  disabled={submitting}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={handleConfirmUpdate}
                  disabled={submitting}
                >
                  {submitting ? 'Updating…' : `Confirm ${pendingStatus}`}
                </button>
              </div>
            </div>
          )}
        </div>
      ) : (
        <div className="disclaimer-box mb-lg" role="status">
          <strong>Read-Only View:</strong> Incident status updates and investigation notes require{' '}
          <span className="text-mono">ANALYST</span> or <span className="text-mono">ADMIN</span>{' '}
          permissions. You can still review current status and audit attribution below.
        </div>
      )}

      {/* Audit Timeline */}
      <div>
        <div
          className="mb-sm"
          style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--color-text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em' }}
        >
          Audit Event Timeline (Oldest First)
        </div>

        {loadingDetail && !detail ? (
          <div className="loading-state">
            <div className="spinner" />
            <span>Loading audit timeline…</span>
          </div>
        ) : detailError && !detail ? (
          <div className="empty-state">
            <div className="empty-icon">🗄️</div>
            <p>Audit timeline could not be retrieved for this incident.</p>
          </div>
        ) : events.length === 0 ? (
          <div className="empty-state">
            <div className="empty-icon">📋</div>
            <p>No audit events recorded for this incident.</p>
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--spacing-sm)' }}>
            {events.map((evt, idx) => {
              const eventKey = evt.event_id ?? `${evt.event_timestamp ?? 'evt'}-${idx}`
              const prevStatus = evt.previous_status
              const nextStatus = evt.new_status
              const actorId = typeof evt.actor_id === 'string' && evt.actor_id.trim()
                ? evt.actor_id.trim()
                : null
              const actorRole = typeof evt.actor_role === 'string' && evt.actor_role.trim()
                ? evt.actor_role.trim()
                : null

              const isTriageEvent = evt.event_type === 'triage_updated'
              const cardModifier = getEventCardModifierClass(evt.event_type)

              return (
                <div
                  key={eventKey}
                  className={`audit-event-card ${cardModifier}`}
                >
                  <div
                    className="mb-sm"
                    style={{
                      display: 'flex',
                      flexWrap: 'wrap',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 'var(--spacing-sm)',
                    }}
                  >
                    <div className="flex-center gap-sm" style={{ flexWrap: 'wrap' }}>
                      <span
                        className={`badge ${getEventTypeBadgeClass(evt.event_type)}`}
                        style={
                          evt.event_type === 'status_changed'
                            ? { background: 'rgba(99,102,241,0.18)', color: 'var(--color-primary)' }
                            : undefined
                        }
                      >
                        {evt.event_type || 'event'}
                      </span>

                      {isTriageEvent ? (
                        <span
                          className="flex-center gap-xs"
                          style={{ fontSize: '0.76rem', color: 'var(--color-text-muted)', flexWrap: 'wrap' }}
                        >
                          <span className="badge badge-muted">Triage Update</span>
                          <span>Status unchanged:</span>
                          <span className={`badge ${getStatusBadgeClass(nextStatus || prevStatus)}`}>
                            {nextStatus || prevStatus || '—'}
                          </span>
                        </span>
                      ) : (
                        <span style={{ fontSize: '0.78rem', color: 'var(--color-text-muted)' }}>
                          {prevStatus ? (
                            <span className={`badge ${getStatusBadgeClass(prevStatus)}`}>
                              {prevStatus}
                            </span>
                          ) : (
                            <span className="badge badge-muted">Initial</span>
                          )}
                          {' → '}
                          <span className={`badge ${getStatusBadgeClass(nextStatus)}`}>
                            {nextStatus || '—'}
                          </span>
                        </span>
                      )}
                    </div>

                    <span
                      className="text-mono"
                      style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)' }}
                    >
                      {formatTimestampUtc(evt.event_timestamp)}
                    </span>
                  </div>

                  {/* Operator / System Audit Attribution */}
                  <div
                    className="mb-sm"
                    style={{
                      display: 'flex',
                      flexWrap: 'wrap',
                      alignItems: 'center',
                      gap: 'var(--spacing-xs)',
                      fontSize: '0.75rem',
                      color: 'var(--color-text-muted)',
                    }}
                  >
                    <span className="text-dim">Actor:</span>
                    {actorId || actorRole ? (
                      <>
                        {actorId && (
                          <span className="text-mono" style={{ color: 'var(--color-text)' }}>
                            {actorId}
                          </span>
                        )}
                        {actorRole && (
                          <span className={`badge ${getActorRoleBadgeClass(actorRole)}`}>
                            {actorRole}
                          </span>
                        )}
                      </>
                    ) : (
                      <span className="badge badge-muted">
                        {evt.event_type === 'incident_created' ? 'System' : 'System / Unattributed'}
                      </span>
                    )}
                  </div>

                  <div
                    style={{
                      fontSize: '0.8rem',
                      color: evt.description ? 'var(--color-text)' : 'var(--color-text-dim)',
                      lineHeight: 1.5,
                      whiteSpace: 'pre-wrap',
                      wordBreak: 'break-word',
                    }}
                  >
                    {evt.description || '—'}
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </div>
    </div>
  )
}
