import { useEffect, useRef, useState } from 'react'
import { parseApiError, updateIncidentTriage } from '../api/client'
import { useAuth } from '../context/AuthContext'

const MAX_TRIAGE_FIELD_LENGTH = 2000
const MAX_OPERATOR_NOTE_LENGTH = 500
const ADVISORY_DISCLAIMER_TEXT =
  'Statistical signals and temporal correlations are investigation leads, not proven causal root causes.'

function getSeverityBadgeClass(severity) {
  switch (severity) {
    case 'Critical':
    case 'High':
      return 'badge-danger'
    case 'Medium':
      return 'badge-warning'
    case 'Low':
      return 'badge-info'
    default:
      return 'badge-muted'
  }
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

function sanitizeSafeErrorDetail(rawMessage) {
  if (typeof rawMessage !== 'string') return ''
  const cleaned = rawMessage.replace(/[\r\n\t]+/g, ' ').trim()
  if (!cleaned) return ''
  return cleaned.length > 220 ? `${cleaned.slice(0, 220)}…` : cleaned
}

function formatTriageSaveError(err) {
  const status = err?.status
  const safeDetail = sanitizeSafeErrorDetail(err?.message)

  if (status === 401) {
    return 'Session expired or unauthorized (401). Please sign in again.'
  }
  if (status === 403) {
    return 'Insufficient permissions (403): ANALYST or ADMIN role is required to update incident triage.'
  }
  if (status === 404) {
    return 'Incident was not found in persistent storage (404). Refreshing incident state.'
  }
  if (status === 503) {
    return 'Persistent database is temporarily unavailable (503). Triage update was not saved.'
  }
  if (status === 400 || status === 422) {
    return safeDetail
      ? `Validation error (${status}): ${safeDetail}`
      : `Validation error (${status}): check field lengths and input characters.`
  }
  if (typeof status === 'number' && status >= 500) {
    return 'Server error saving triage update. Please try again.'
  }
  return safeDetail || 'Failed to save incident triage update.'
}

function normalizePersistedText(value) {
  return typeof value === 'string' ? value.trim() : ''
}

export default function IncidentTriagePanel({
  incidentId,
  incident = null,
  detail = null,
  loadingDetail = false,
  detailError = null,
  onRefreshDetail,
  onUpdated,
  onPivotToLogs,
}) {
  const { canManageIncidents, isAuthenticated, isAuthDisabled } = useAuth()

  const rawId = incidentId !== undefined ? incidentId : incident?.incident_id
  const normalizedId =
    typeof rawId === 'string'
      ? rawId.trim() || null
      : rawId != null
        ? String(rawId).trim() || null
        : null

  const activeIncident = detail ?? incident ?? null
  const savedRcaText = normalizePersistedText(activeIncident?.rca_summary)
  const savedActionText = normalizePersistedText(activeIncident?.response_action)

  const [rcaDraft, setRcaDraft] = useState('')
  const [actionDraft, setActionDraft] = useState('')
  const [operatorNote, setOperatorNote] = useState('')
  const [isDirty, setIsDirty] = useState(false)

  const [submitting, setSubmitting] = useState(false)
  const [actionError, setActionError] = useState(null)
  const [actionSuccess, setActionSuccess] = useState(null)

  const activeIdRef = useRef(normalizedId)
  const patchControllerRef = useRef(null)
  activeIdRef.current = normalizedId

  // Reset local editor & abort in-flight save when switching incidents
  useEffect(() => {
    if (patchControllerRef.current) {
      patchControllerRef.current.abort()
      patchControllerRef.current = null
    }
    setRcaDraft('')
    setActionDraft('')
    setOperatorNote('')
    setIsDirty(false)
    setSubmitting(false)
    setActionError(null)
    setActionSuccess(null)
  }, [normalizedId])

  // Sync clean drafts when authoritative detail updates arrive
  useEffect(() => {
    if (!isDirty && !submitting) {
      setRcaDraft(savedRcaText)
      setActionDraft(savedActionText)
    }
  }, [savedRcaText, savedActionText, isDirty, submitting])

  // Abort in-flight PATCH on unmount
  useEffect(() => {
    return () => {
      if (patchControllerRef.current) {
        patchControllerRef.current.abort()
        patchControllerRef.current = null
      }
    }
  }, [])

  if (!normalizedId) {
    return (
      <div className="card mb-lg">
        <div className="section-title">Incident Triage Workbench</div>
        <div className="empty-state">
          <div className="empty-icon">🧭</div>
          <p>
            Select a persisted incident to review deterministic advisory investigation leads,
            document root-cause hypotheses, and record mitigation actions.
          </p>
        </div>
      </div>
    )
  }

  const isNonPersistent =
    detail?.persisted === false ||
    incident?.persisted === false ||
    detail?.storage_backend === 'memory_fallback' ||
    incident?.storage_backend === 'memory_fallback'

  const advisory =
    detail?.advisory_guidance && typeof detail.advisory_guidance === 'object'
      ? detail.advisory_guidance
      : null
  const evidence =
    advisory?.evidence_used && typeof advisory.evidence_used === 'object'
      ? advisory.evidence_used
      : null
  const recommendedChecks = Array.isArray(advisory?.recommended_checks)
    ? advisory.recommended_checks.filter((item) => typeof item === 'string' && item.trim())
    : []
  const topFeaturesFromEvidence = Array.isArray(evidence?.top_features)
    ? evidence.top_features.filter((f) => typeof f === 'string' && f.trim())
    : (activeIncident?.top_contributing_features ?? [])
        .map((f) => (typeof f?.feature === 'string' ? f.feature.trim() : ''))
        .filter(Boolean)

  const trimmedRca = rcaDraft.trim()
  const trimmedAction = actionDraft.trim()
  const trimmedNote = operatorNote.trim()

  const rcaChanged = trimmedRca !== savedRcaText
  const actionChanged = trimmedAction !== savedActionText
  const hasTriageFieldChanges = rcaChanged || actionChanged

  const detailReadyForEdit = Boolean(detail) && !loadingDetail && !detailError
  const canEditTriage = canManageIncidents && !isNonPersistent && detailReadyForEdit && !submitting

  const rcaRemaining = MAX_TRIAGE_FIELD_LENGTH - rcaDraft.length
  const actionRemaining = MAX_TRIAGE_FIELD_LENGTH - actionDraft.length
  const noteRemaining = MAX_OPERATOR_NOTE_LENGTH - operatorNote.length

  const requestIdValue =
    (typeof evidence?.request_id === 'string' && evidence.request_id.trim()) ||
    (typeof activeIncident?.request_id === 'string' && activeIncident.request_id.trim()) ||
    null

  const executeTriagePatch = async (payload, successFallback) => {
    if (!canManageIncidents || isNonPersistent || !normalizedId || submitting) {
      return
    }

    if (patchControllerRef.current) {
      patchControllerRef.current.abort()
    }
    const controller = new AbortController()
    patchControllerRef.current = controller
    const targetIncidentId = normalizedId

    setSubmitting(true)
    setActionError(null)
    setActionSuccess(null)

    try {
      const res = await updateIncidentTriage(targetIncidentId, payload, {
        signal: controller.signal,
      })

      if (activeIdRef.current !== targetIncidentId || controller.signal.aborted) {
        return
      }

      const updatedIncident = res?.incident ?? null
      const nextRca = normalizePersistedText(updatedIncident?.rca_summary)
      const nextAction = normalizePersistedText(updatedIncident?.response_action)

      setRcaDraft(nextRca)
      setActionDraft(nextAction)
      setOperatorNote('')
      setIsDirty(false)
      setActionSuccess(
        sanitizeSafeErrorDetail(res?.message) || successFallback
      )
      setSubmitting(false)

      if (typeof onUpdated === 'function' && updatedIncident) {
        onUpdated(updatedIncident, { refreshDetail: true })
      } else if (typeof onRefreshDetail === 'function') {
        onRefreshDetail()
      }
    } catch (err) {
      if (err?.name === 'AbortError' || activeIdRef.current !== targetIncidentId) {
        return
      }

      const friendly = err?.status
        ? formatTriageSaveError(err)
        : sanitizeSafeErrorDetail(
            await parseApiError(err, 'Failed to save incident triage update.')
          ) || 'Failed to save incident triage update.'

      setActionError(friendly)
      setSubmitting(false)

      if (err?.status === 404 && typeof onRefreshDetail === 'function') {
        onRefreshDetail()
      }
    } finally {
      if (patchControllerRef.current === controller) {
        patchControllerRef.current = null
      }
    }
  }

  const handleSaveTriage = async (e) => {
    e.preventDefault()
    if (!canEditTriage) return

    if (
      rcaDraft.includes('\0') ||
      actionDraft.includes('\0') ||
      operatorNote.includes('\0')
    ) {
      setActionError('Triage fields and operator notes must not contain NUL bytes.')
      return
    }
    if (trimmedRca.length > MAX_TRIAGE_FIELD_LENGTH) {
      setActionError(
        `RCA summary must not exceed ${MAX_TRIAGE_FIELD_LENGTH} characters.`
      )
      return
    }
    if (trimmedAction.length > MAX_TRIAGE_FIELD_LENGTH) {
      setActionError(
        `Response action must not exceed ${MAX_TRIAGE_FIELD_LENGTH} characters.`
      )
      return
    }
    if (trimmedNote.length > MAX_OPERATOR_NOTE_LENGTH) {
      setActionError(
        `Operator note must not exceed ${MAX_OPERATOR_NOTE_LENGTH} characters.`
      )
      return
    }
    if (!hasTriageFieldChanges) {
      setActionError(
        'Modify RCA Summary or Response Action before saving (the backend requires at least one triage field change).'
      )
      return
    }

    const payload = {}
    if (rcaChanged) {
      payload.rca_summary = trimmedRca ? trimmedRca : null
    }
    if (actionChanged) {
      payload.response_action = trimmedAction ? trimmedAction : null
    }
    if (trimmedNote) {
      payload.operator_note = trimmedNote
    }

    await executeTriagePatch(
      payload,
      `Triage notes updated for incident ${normalizedId}.`
    )
  }

  const handleClearField = async (fieldName) => {
    if (!canEditTriage) return

    if (operatorNote.includes('\0')) {
      setActionError('Operator note must not contain NUL bytes.')
      return
    }
    if (trimmedNote.length > MAX_OPERATOR_NOTE_LENGTH) {
      setActionError(
        `Operator note must not exceed ${MAX_OPERATOR_NOTE_LENGTH} characters.`
      )
      return
    }

    const payload =
      fieldName === 'rca_summary'
        ? { rca_summary: null }
        : { response_action: null }
    if (trimmedNote) {
      payload.operator_note = trimmedNote
    }

    await executeTriagePatch(
      payload,
      `${fieldName === 'rca_summary' ? 'RCA summary' : 'Response action'} cleared for incident ${normalizedId}.`
    )
  }

  const handleResetDrafts = () => {
    if (submitting) return
    setRcaDraft(savedRcaText)
    setActionDraft(savedActionText)
    setOperatorNote('')
    setIsDirty(false)
    setActionError(null)
    setActionSuccess(null)
  }

  const handleInsertLeadDraft = () => {
    if (!canEditTriage || !advisory?.suggested_summary) return
    setRcaDraft(String(advisory.suggested_summary).slice(0, MAX_TRIAGE_FIELD_LENGTH))
    setIsDirty(true)
    setActionError(null)
    setActionSuccess(null)
  }

  return (
    <div className="card mb-lg" aria-labelledby="triage-workbench-heading">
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
          <div
            id="triage-workbench-heading"
            className="section-title"
            style={{ marginBottom: 4, paddingBottom: 0, borderBottom: 'none' }}
          >
            Incident Triage Workbench
          </div>
          <div style={{ fontSize: '0.78rem', color: 'var(--color-text-muted)' }}>
            Investigate advisory leads, document RCA summary, and record response actions for{' '}
            <code style={{ color: 'var(--color-info)' }}>{normalizedId}</code>
          </div>
        </div>

        <div className="flex-center gap-sm" style={{ flexWrap: 'wrap' }}>
          {activeIncident?.severity && (
            <span className={`badge ${getSeverityBadgeClass(activeIncident.severity)}`}>
              Severity: {activeIncident.severity}
            </span>
          )}
          {activeIncident?.status && (
            <span className={`badge ${getStatusBadgeClass(activeIncident.status)}`}>
              Status: {activeIncident.status}
            </span>
          )}
          {isAuthenticated && !canManageIncidents && (
            <span className="badge badge-muted">Read-Only</span>
          )}
          {isAuthDisabled && (
            <span className="badge badge-warning">Dev Mode</span>
          )}
          {typeof onRefreshDetail === 'function' && (
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={onRefreshDetail}
              disabled={loadingDetail || submitting}
            >
              {loadingDetail ? 'Refreshing…' : '↻ Refresh Triage'}
            </button>
          )}
        </div>
      </div>

      {/* Non-persistent storage protection */}
      {isNonPersistent && (
        <div className="warning-banner" role="status">
          <span>
            <strong>⚠ Storage Protection:</strong> This incident is stored in{' '}
            <code>memory_fallback</code> (<code>persisted: false</code>). Persistent RCA
            summaries, response actions, and <code>triage_updated</code> audit events require
            database persistence and are disabled.
          </span>
        </div>
      )}

      {/* Detail & Triage Action Feedback */}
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
        <div className="success-banner" role="status">
          <span>✓ {actionSuccess}</span>
        </div>
      )}

      {/* Saved Triage Summary Snapshot */}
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
          <div className="text-dim" style={{ marginBottom: 2 }}>Persisted RCA Summary</div>
          <div style={{ color: savedRcaText ? 'var(--color-text)' : 'var(--color-text-dim)', wordBreak: 'break-word' }}>
            {detail ? (savedRcaText || 'Not documented yet') : loadingDetail ? 'Loading…' : '—'}
          </div>
        </div>
        <div>
          <div className="text-dim" style={{ marginBottom: 2 }}>Persisted Response Action</div>
          <div style={{ color: savedActionText ? 'var(--color-text)' : 'var(--color-text-dim)', wordBreak: 'break-word' }}>
            {detail ? (savedActionText || 'Not recorded yet') : loadingDetail ? 'Loading…' : '—'}
          </div>
        </div>
        <div>
          <div className="text-dim" style={{ marginBottom: 2 }}>Last Triage / Lifecycle Update</div>
          <div className="text-mono" style={{ color: 'var(--color-text-muted)' }}>
            {formatTimestampUtc(activeIncident?.updated_at)}
          </div>
        </div>
      </div>

      {/* Main Two-Column Workbench Grid */}
      <div className="triage-workbench-grid">
        {/* Left: Deterministic Advisory Guidance */}
        <section className="triage-subpanel" aria-label="Advisory Triage Guidance">
          <div
            className="mb-sm"
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 'var(--spacing-xs)',
            }}
          >
            <div style={{ fontSize: '0.8rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.07em', color: 'var(--color-text-muted)' }}>
              Advisory Investigation Leads
            </div>
            <div className="flex-center gap-xs" style={{ flexWrap: 'wrap' }}>
              <span className="badge badge-info">
                {advisory?.advisory_only === false ? 'Guided' : 'Advisory Only'}
              </span>
              {advisory?.deterministic !== false && (
                <span className="badge badge-accent">Deterministic</span>
              )}
              {advisory?.is_causal_proof === false && (
                <span className="badge badge-muted">Non-Causal</span>
              )}
            </div>
          </div>

          <div className="disclaimer-box mb-md" role="note">
            <strong>Non-Causal Guidance Notice:</strong>{' '}
            {advisory?.disclaimer || ADVISORY_DISCLAIMER_TEXT}
          </div>

          {loadingDetail && !advisory ? (
            <div className="loading-state" style={{ padding: 'var(--spacing-lg) 0' }}>
              <div className="spinner" />
              <span>Loading advisory guidance…</span>
            </div>
          ) : !advisory ? (
            <div className="empty-state" style={{ padding: 'var(--spacing-md)' }}>
              <p>
                {detailError
                  ? 'Advisory guidance could not be loaded for this incident.'
                  : 'No persisted advisory guidance available for this incident.'}
              </p>
            </div>
          ) : (
            <div className="flex-col gap-md">
              {/* Suggested Investigation Lead */}
              {advisory.suggested_summary && (
                <div>
                  <div
                    className="flex-between mb-xs"
                    style={{ flexWrap: 'wrap', gap: 'var(--spacing-xs)', marginBottom: 4 }}
                  >
                    <span style={{ fontSize: '0.74rem', fontWeight: 600, color: 'var(--color-text-dim)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                      Suggested Lead (Unconfirmed Hypothesis)
                    </span>
                    {canManageIncidents && !isNonPersistent && (
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        onClick={handleInsertLeadDraft}
                        disabled={!canEditTriage}
                        title="Populate RCA draft field for operator review (does not save automatically)"
                      >
                        Copy to RCA Draft
                      </button>
                    )}
                  </div>
                  <div
                    style={{
                      background: 'var(--color-bg)',
                      border: '1px solid var(--color-border-soft)',
                      borderRadius: 'var(--radius-sm)',
                      padding: 'var(--spacing-sm) var(--spacing-md)',
                      fontSize: '0.8rem',
                      color: 'var(--color-text)',
                      lineHeight: 1.55,
                    }}
                  >
                    {advisory.suggested_summary}
                  </div>
                </div>
              )}

              {/* Recommended Investigation Checks */}
              <div>
                <div style={{ fontSize: '0.74rem', fontWeight: 600, color: 'var(--color-text-dim)', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: 6 }}>
                  Suggested Investigation Steps
                </div>
                {recommendedChecks.length === 0 ? (
                  <div style={{ fontSize: '0.78rem', color: 'var(--color-text-dim)' }}>
                    No additional investigation steps generated.
                  </div>
                ) : (
                  <ol className="triage-checks-list">
                    {recommendedChecks.map((step, idx) => (
                      <li key={`adv-step-${idx}`}>{step}</li>
                    ))}
                  </ol>
                )}
              </div>

              {/* Supporting Evidence & Contributing Features */}
              <div>
                <div style={{ fontSize: '0.74rem', fontWeight: 600, color: 'var(--color-text-dim)', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: 6 }}>
                  Supporting Statistical &amp; Correlation Evidence
                </div>
                <div className="triage-evidence-grid">
                  <div className="triage-evidence-item">
                    <div className="text-dim">Request ID</div>
                    <div className="text-mono" style={{ color: 'var(--color-text)', marginTop: 2 }}>
                      {requestIdValue || '—'}
                    </div>
                    {requestIdValue && typeof onPivotToLogs === 'function' && (
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm mt-sm"
                        onClick={() => onPivotToLogs({ request_id: requestIdValue })}
                      >
                        Trace Request Logs
                      </button>
                    )}
                  </div>
                  <div className="triage-evidence-item">
                    <div className="text-dim">Correlated Logs</div>
                    <div style={{ color: 'var(--color-text)', marginTop: 2 }}>
                      {typeof evidence?.correlated_log_count === 'number'
                        ? `${evidence.correlated_log_count} linked (${evidence.exact_request_match_count ?? 0} exact request match)`
                        : '—'}
                    </div>
                  </div>
                  <div className="triage-evidence-item">
                    <div className="text-dim">Top Reconstruction Features</div>
                    <div className="text-mono" style={{ color: 'var(--color-text)', marginTop: 2 }}>
                      {topFeaturesFromEvidence.length > 0
                        ? topFeaturesFromEvidence.join(', ')
                        : '—'}
                    </div>
                  </div>
                  <div className="triage-evidence-item">
                    <div className="text-dim">Correlated Services &amp; Errors</div>
                    <div style={{ color: 'var(--color-text)', marginTop: 2 }}>
                      {Array.isArray(evidence?.correlated_services) && evidence.correlated_services.length > 0
                        ? evidence.correlated_services.join(', ')
                        : '—'}
                      {Array.isArray(evidence?.observed_error_types) && evidence.observed_error_types.length > 0
                        ? ` · ${evidence.observed_error_types.join(', ')}`
                        : ''}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}
        </section>

        {/* Right: Triage Documentation Form */}
        <section className="triage-subpanel" aria-label="Triage Documentation">
          <div
            className="mb-sm"
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 'var(--spacing-xs)',
            }}
          >
            <div style={{ fontSize: '0.8rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.07em', color: 'var(--color-text-muted)' }}>
              RCA &amp; Response Action
            </div>
            {isDirty && canManageIncidents && !isNonPersistent && (
              <span className="badge badge-warning">Unsaved Draft</span>
            )}
          </div>

          {!canManageIncidents && (
            <div className="disclaimer-box mb-md" role="status">
              <strong>Read-Only View:</strong> Editing RCA summaries and response actions requires{' '}
              <span className="text-mono">ANALYST</span> or <span className="text-mono">ADMIN</span>{' '}
              permissions. Saved values remain visible below for review.
            </div>
          )}

          <form onSubmit={handleSaveTriage} noValidate className="flex-col gap-md">
            {/* RCA Summary */}
            <div>
              <div
                className="flex-between"
                style={{ marginBottom: 6, flexWrap: 'wrap', gap: 'var(--spacing-xs)' }}
              >
                <label
                  htmlFor="triage-rca-summary"
                  style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--color-text-muted)' }}
                >
                  RCA Summary
                </label>
                <div className="flex-center gap-sm">
                  <span
                    className="text-mono"
                    style={{
                      fontSize: '0.73rem',
                      color: rcaRemaining <= 150 ? 'var(--color-warning)' : 'var(--color-text-dim)',
                    }}
                  >
                    {rcaDraft.length}/{MAX_TRIAGE_FIELD_LENGTH}
                  </span>
                  {canManageIncidents && savedRcaText && (
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      disabled={!canEditTriage}
                      onClick={() => handleClearField('rca_summary')}
                    >
                      Clear RCA
                    </button>
                  )}
                </div>
              </div>
              <textarea
                id="triage-rca-summary"
                className="triage-form-textarea"
                rows={4}
                maxLength={MAX_TRIAGE_FIELD_LENGTH}
                value={rcaDraft}
                onChange={(e) => {
                  setRcaDraft(e.target.value)
                  setIsDirty(true)
                  setActionError(null)
                  setActionSuccess(null)
                }}
                readOnly={!canManageIncidents}
                disabled={canManageIncidents && !canEditTriage}
                placeholder={
                  canManageIncidents
                    ? 'Document confirmed root-cause findings or investigation hypothesis (clear text and save to remove)…'
                    : 'No RCA summary documented.'
                }
              />
            </div>

            {/* Response Action */}
            <div>
              <div
                className="flex-between"
                style={{ marginBottom: 6, flexWrap: 'wrap', gap: 'var(--spacing-xs)' }}
              >
                <label
                  htmlFor="triage-response-action"
                  style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--color-text-muted)' }}
                >
                  Response Action / Mitigation
                </label>
                <div className="flex-center gap-sm">
                  <span
                    className="text-mono"
                    style={{
                      fontSize: '0.73rem',
                      color: actionRemaining <= 150 ? 'var(--color-warning)' : 'var(--color-text-dim)',
                    }}
                  >
                    {actionDraft.length}/{MAX_TRIAGE_FIELD_LENGTH}
                  </span>
                  {canManageIncidents && savedActionText && (
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      disabled={!canEditTriage}
                      onClick={() => handleClearField('response_action')}
                    >
                      Clear Action
                    </button>
                  )}
                </div>
              </div>
              <textarea
                id="triage-response-action"
                className="triage-form-textarea"
                rows={3}
                maxLength={MAX_TRIAGE_FIELD_LENGTH}
                value={actionDraft}
                onChange={(e) => {
                  setActionDraft(e.target.value)
                  setIsDirty(true)
                  setActionError(null)
                  setActionSuccess(null)
                }}
                readOnly={!canManageIncidents}
                disabled={canManageIncidents && !canEditTriage}
                placeholder={
                  canManageIncidents
                    ? 'Record mitigation steps, rollback actions, or follow-up tickets (clear text and save to remove)…'
                    : 'No response action recorded.'
                }
              />
            </div>

            {/* Operator Audit Note */}
            {canManageIncidents && (
              <div>
                <div
                  className="flex-between"
                  style={{ marginBottom: 6, flexWrap: 'wrap', gap: 'var(--spacing-xs)' }}
                >
                  <label
                    htmlFor="triage-operator-note"
                    style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--color-text-muted)' }}
                  >
                    Operator Audit Note (optional)
                  </label>
                  <span
                    className="text-mono"
                    style={{
                      fontSize: '0.73rem',
                      color: noteRemaining <= 50 ? 'var(--color-warning)' : 'var(--color-text-dim)',
                    }}
                  >
                    {operatorNote.length}/{MAX_OPERATOR_NOTE_LENGTH} ({noteRemaining} remaining)
                  </span>
                </div>
                <textarea
                  id="triage-operator-note"
                  className="triage-form-textarea"
                  rows={2}
                  maxLength={MAX_OPERATOR_NOTE_LENGTH}
                  value={operatorNote}
                  onChange={(e) => {
                    setOperatorNote(e.target.value)
                    setActionError(null)
                  }}
                  disabled={!canEditTriage}
                  placeholder="Optional note appended to the triage_updated audit event (max 500 chars)…"
                />
              </div>
            )}

            {/* Save & Reset Controls */}
            {canManageIncidents && (
              <div
                style={{
                  display: 'flex',
                  flexWrap: 'wrap',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 'var(--spacing-sm)',
                }}
              >
                <span style={{ fontSize: '0.75rem', color: 'var(--color-text-dim)' }}>
                  {loadingDetail && !detail
                    ? 'Waiting for persistent incident detail…'
                    : hasTriageFieldChanges
                      ? 'Changes ready to persist without altering incident status.'
                      : 'Edit RCA Summary or Response Action to enable saving.'}
                </span>
                <div className="flex-center gap-sm">
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={handleResetDrafts}
                    disabled={submitting || (!isDirty && !trimmedNote)}
                  >
                    Reset Draft
                  </button>
                  <button
                    type="submit"
                    className="btn btn-primary btn-sm"
                    disabled={!canEditTriage || !hasTriageFieldChanges}
                  >
                    {submitting ? 'Saving Triage…' : 'Save Triage Update'}
                  </button>
                </div>
              </div>
            )}
          </form>
        </section>
      </div>
    </div>
  )
}
