import { useCallback, useEffect, useRef, useState } from 'react'
import {
  resetAdminUserPassword,
  updateAdminUserProfile,
  updateAdminUserRole,
  updateAdminUserStatus,
} from '../../api/client'
import {
  ADMIN_FIELD_ERROR_STYLE,
  ADMIN_FIELD_LABEL_STYLE,
  ADMIN_INPUT_STYLE,
  ADMIN_ROLE_OPTIONS,
  MAX_ADMIN_PASSWORD_LENGTH,
  MAX_DISPLAY_NAME_LENGTH,
  MIN_ADMIN_PASSWORD_LENGTH,
  formatAdminApiError,
  formatUtcTimestamp,
  getRoleBadgeClass,
  validateNewPasswordValue,
} from './adminUiUtils'

function getRoleImpactNote(role) {
  switch (role) {
    case 'ADMIN':
      return 'Grants full operator permissions including Admin User management, Incident lifecycle updates, and correlation refreshes.'
    case 'ANALYST':
      return 'Grants Incident lifecycle management and correlation refreshes, without Admin console access.'
    case 'VIEWER':
      return 'Restricts operator to read-only dashboard monitoring without Incident mutations or Admin access.'
    default:
      return 'Updates operator authorization permissions on the backend.'
  }
}

export default function AdminUserDetailPanel({
  selectedUser,
  selectedUserId,
  detailLoading,
  detailError,
  currentUserId,
  isAdmin,
  onRetryDetail,
  onUserMutated,
}) {
  const [displayNameDraft, setDisplayNameDraft] = useState('')
  const [profileError, setProfileError] = useState('')

  const [roleDraft, setRoleDraft] = useState('VIEWER')
  const [confirmRoleChange, setConfirmRoleChange] = useState(false)

  const [confirmDeactivate, setConfirmDeactivate] = useState(false)

  const [resetNewPassword, setResetNewPassword] = useState('')
  const [resetConfirmPassword, setResetConfirmPassword] = useState('')
  const [showResetNew, setShowResetNew] = useState(false)
  const [showResetConfirm, setShowResetConfirm] = useState(false)
  const [resetFieldErrors, setResetFieldErrors] = useState({})
  const [oneTimeTempPassword, setOneTimeTempPassword] = useState(null)

  const [activeMutation, setActiveMutation] = useState('')
  const [actionError, setActionError] = useState('')
  const [actionSuccess, setActionSuccess] = useState('')

  const mountedRef = useRef(true)
  const mutatingRef = useRef(false)
  const abortControllerRef = useRef(null)
  const trackedUserIdRef = useRef(selectedUserId || null)

  const clearResetPasswordFields = useCallback(() => {
    setResetNewPassword('')
    setResetConfirmPassword('')
    setShowResetNew(false)
    setShowResetConfirm(false)
  }, [])

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      if (abortControllerRef.current) {
        abortControllerRef.current.abort()
        abortControllerRef.current = null
      }
    }
  }, [])

  // Reset form drafts and transient secrets whenever a different user is selected
  useEffect(() => {
    const prevUserId = trackedUserIdRef.current
    trackedUserIdRef.current = selectedUserId || null

    if (prevUserId !== (selectedUserId || null)) {
      if (abortControllerRef.current) {
        abortControllerRef.current.abort()
        abortControllerRef.current = null
      }
      mutatingRef.current = false
      setActiveMutation('')
      setActionError('')
      setActionSuccess('')
      setProfileError('')
      setConfirmRoleChange(false)
      setConfirmDeactivate(false)
      setResetFieldErrors({})
      setOneTimeTempPassword(null)
      clearResetPasswordFields()
    }
  }, [clearResetPasswordFields, selectedUserId])

  useEffect(() => {
    if (selectedUser) {
      setDisplayNameDraft(selectedUser.display_name ?? '')
      setRoleDraft(selectedUser.role ?? 'VIEWER')
    } else {
      setDisplayNameDraft('')
      setRoleDraft('VIEWER')
    }
  }, [selectedUser])

  const runMutation = async (mutationName, fn) => {
    if (mutatingRef.current || !isAdmin || !selectedUser?.user_id) {
      return null
    }
    const targetUserId = selectedUser.user_id

    if (abortControllerRef.current) {
      abortControllerRef.current.abort()
    }
    const controller = new AbortController()
    abortControllerRef.current = controller

    mutatingRef.current = true
    setActiveMutation(mutationName)
    setActionError('')
    setActionSuccess('')

    try {
      const response = await fn(targetUserId, controller.signal)
      if (!mountedRef.current || trackedUserIdRef.current !== targetUserId) {
        return null
      }
      return response
    } catch (err) {
      if (!mountedRef.current || err?.name === 'AbortError' || trackedUserIdRef.current !== targetUserId) {
        return null
      }
      setActionError(formatAdminApiError(err))
      return null
    } finally {
      if (abortControllerRef.current === controller) {
        abortControllerRef.current = null
      }
      mutatingRef.current = false
      if (mountedRef.current) {
        setActiveMutation('')
      }
    }
  }

  if (!selectedUserId) {
    return (
      <section className="card" aria-label="Selected user details">
        <div className="empty-state">
          <div className="empty-icon">👤</div>
          <p>Select an operator from the table to inspect account details or manage access.</p>
        </div>
      </section>
    )
  }

  if (detailLoading && !selectedUser) {
    return (
      <section className="card" aria-label="Selected user details">
        <div className="loading-state">
          <div className="spinner" aria-hidden="true" />
          <span>Loading user details…</span>
        </div>
      </section>
    )
  }

  if (detailError && !selectedUser) {
    return (
      <section className="card" aria-label="Selected user details">
        <div className="error-banner" role="alert">
          <span aria-hidden="true">⚠</span>
          <span>{detailError}</span>
        </div>
        {typeof onRetryDetail === 'function' && (
          <button type="button" className="btn btn-ghost btn-sm" onClick={onRetryDetail}>
            ↻ Retry User Detail
          </button>
        )}
      </section>
    )
  }

  if (!selectedUser) {
    return null
  }

  const isBusy = Boolean(activeMutation)
  const isSelf = Boolean(currentUserId && selectedUser.user_id === currentUserId)
  const trimmedDisplayDraft = displayNameDraft.trim()
  const displayUnchanged = trimmedDisplayDraft === (selectedUser.display_name ?? '')
  const roleUnchanged = roleDraft === selectedUser.role

  const handleProfileSave = async (e) => {
    e.preventDefault()
    if (isBusy) return

    if (!trimmedDisplayDraft) {
      setProfileError('Display name must not be empty.')
      return
    }
    if (trimmedDisplayDraft.length > MAX_DISPLAY_NAME_LENGTH) {
      setProfileError(`Display name must not exceed ${MAX_DISPLAY_NAME_LENGTH} characters.`)
      return
    }
    setProfileError('')

    const res = await runMutation('profile', (uid, signal) =>
      updateAdminUserProfile(uid, { display_name: trimmedDisplayDraft }, { signal })
    )
    if (res && mountedRef.current) {
      setActionSuccess(res.message || 'Operator profile updated.')
      if (typeof onUserMutated === 'function') {
        onUserMutated(res)
      }
    }
  }

  const handleConfirmRoleChange = async () => {
    if (isBusy || roleUnchanged) return
    const nextRole = roleDraft
    const res = await runMutation('role', (uid, signal) =>
      updateAdminUserRole(uid, { role: nextRole }, { signal })
    )
    if (mountedRef.current) {
      setConfirmRoleChange(false)
    }
    if (res && mountedRef.current) {
      setActionSuccess(res.message || `Operator role changed to ${nextRole}.`)
      if (typeof onUserMutated === 'function') {
        onUserMutated(res)
      }
    }
  }

  const handleStatusChange = async (nextActive) => {
    if (isBusy) return
    const res = await runMutation('status', (uid, signal) =>
      updateAdminUserStatus(uid, { is_active: Boolean(nextActive) }, { signal })
    )
    if (mountedRef.current) {
      setConfirmDeactivate(false)
    }
    if (res && mountedRef.current) {
      setActionSuccess(
        res.message || (nextActive ? 'Operator account activated.' : 'Operator account deactivated.')
      )
      if (typeof onUserMutated === 'function') {
        onUserMutated(res)
      }
    }
  }

  const handlePasswordResetSubmit = async (e) => {
    e.preventDefault()
    if (isBusy) return

    const rawNew = resetNewPassword
    const rawConfirm = resetConfirmPassword
    const nextErrors = {}

    const pwError = validateNewPasswordValue(rawNew, 'New password')
    if (pwError) {
      nextErrors.newPassword = pwError
    }
    if (!rawConfirm) {
      nextErrors.confirmPassword = 'Please confirm the new password.'
    } else if (rawConfirm !== rawNew) {
      nextErrors.confirmPassword = 'Password confirmation does not match.'
    }

    if (Object.keys(nextErrors).length > 0) {
      setResetFieldErrors(nextErrors)
      return
    }

    setResetFieldErrors({})
    setOneTimeTempPassword(null)

    let res = null
    try {
      res = await runMutation('password-reset', (uid, signal) =>
        resetAdminUserPassword(uid, { new_password: rawNew }, { signal })
      )
    } finally {
      if (mountedRef.current) {
        clearResetPasswordFields()
      }
    }

    if (res && mountedRef.current) {
      const returnedTemp =
        typeof res.temporary_password === 'string' && res.temporary_password
          ? res.temporary_password
          : typeof res.generated_password === 'string' && res.generated_password
            ? res.generated_password
            : null
      if (returnedTemp) {
        setOneTimeTempPassword(returnedTemp)
      }
      setActionSuccess(
        res.message || 'Operator password reset successfully. Existing sessions have been invalidated.'
      )
      if (typeof onUserMutated === 'function') {
        onUserMutated(res)
      }
    }
  }

  return (
    <section className="card" aria-label={`Details for ${selectedUser.username}`}>
      <div className="flex-between mb-md" style={{ flexWrap: 'wrap', gap: 'var(--spacing-sm)' }}>
        <div>
          <div className="flex-center gap-sm" style={{ flexWrap: 'wrap' }}>
            <h2 style={{ fontSize: '1.1rem' }}>{selectedUser.display_name}</h2>
            <span className={`badge ${getRoleBadgeClass(selectedUser.role)}`}>
              {selectedUser.role}
            </span>
            <span
              className={`badge ${selectedUser.is_active ? 'badge-success' : 'badge-muted'}`}
            >
              {selectedUser.is_active ? 'Active' : 'Inactive'}
            </span>
            {isSelf && <span className="badge badge-info">Current Session</span>}
          </div>
          <div className="text-mono text-muted" style={{ fontSize: '0.78rem', marginTop: 4 }}>
            @{selectedUser.username} · ID: {selectedUser.user_id}
          </div>
        </div>

        {typeof onRetryDetail === 'function' && (
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={onRetryDetail}
            disabled={detailLoading || isBusy}
          >
            {detailLoading ? 'Refreshing…' : '↻ Refresh Detail'}
          </button>
        )}
      </div>

      {detailError && (
        <div className="error-banner" role="alert">
          <span aria-hidden="true">⚠</span>
          <span>{detailError}</span>
        </div>
      )}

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
          <span aria-hidden="true">✓</span>
          <span>{actionSuccess}</span>
        </div>
      )}

      {oneTimeTempPassword && (
        <div
          role="status"
          aria-live="polite"
          style={{
            padding: 'var(--spacing-sm) var(--spacing-md)',
            background: 'rgba(245, 158, 11, 0.1)',
            border: '1px solid rgba(245, 158, 11, 0.35)',
            borderRadius: 'var(--radius-sm)',
            marginBottom: 'var(--spacing-md)',
          }}
        >
          <div className="flex-between gap-sm" style={{ marginBottom: 4 }}>
            <strong style={{ color: 'var(--color-warning)', fontSize: '0.8rem' }}>
              One-Time Returned Password (Shown Once)
            </strong>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setOneTimeTempPassword(null)}
            >
              Dismiss
            </button>
          </div>
          <div className="text-mono" style={{ fontSize: '0.84rem', wordBreak: 'break-all' }}>
            {oneTimeTempPassword}
          </div>
        </div>
      )}

      {/* Account Metadata (Read-Only) */}
      <div
        className="grid-4 mb-lg"
        style={{
          background: 'var(--color-bg)',
          border: '1px solid var(--color-border-soft)',
          borderRadius: 'var(--radius-sm)',
          padding: 'var(--spacing-sm) var(--spacing-md)',
        }}
      >
        <div>
          <div className="text-dim" style={{ fontSize: '0.7rem', textTransform: 'uppercase' }}>
            Token Version
          </div>
          <div className="text-mono" style={{ fontSize: '0.82rem' }}>
            v{selectedUser.token_version ?? '—'}
          </div>
        </div>
        <div>
          <div className="text-dim" style={{ fontSize: '0.7rem', textTransform: 'uppercase' }}>
            Created (UTC)
          </div>
          <div className="text-mono" style={{ fontSize: '0.76rem' }}>
            {formatUtcTimestamp(selectedUser.created_at)}
          </div>
        </div>
        <div>
          <div className="text-dim" style={{ fontSize: '0.7rem', textTransform: 'uppercase' }}>
            Updated (UTC)
          </div>
          <div className="text-mono" style={{ fontSize: '0.76rem' }}>
            {formatUtcTimestamp(selectedUser.updated_at)}
          </div>
        </div>
        <div>
          <div className="text-dim" style={{ fontSize: '0.7rem', textTransform: 'uppercase' }}>
            Last Login (UTC)
          </div>
          <div className="text-mono" style={{ fontSize: '0.76rem' }}>
            {formatUtcTimestamp(selectedUser.last_login_at)}
          </div>
        </div>
      </div>

      <div className="grid-2" style={{ alignItems: 'start' }}>
        {/* Left column: Edit Profile, Role Change, Account Status */}
        <div className="flex-col gap-md">
          {/* Edit Profile */}
          <form
            onSubmit={handleProfileSave}
            noValidate
            style={{
              border: '1px solid var(--color-border-soft)',
              borderRadius: 'var(--radius-sm)',
              padding: 'var(--spacing-md)',
            }}
          >
            <h3 style={{ fontSize: '0.9rem', marginBottom: 4 }}>Edit Profile</h3>
            <p className="text-muted mb-sm" style={{ fontSize: '0.76rem' }}>
              Only display name is editable. User ID and username are immutable.
            </p>
            <label htmlFor="detail-display-name" style={ADMIN_FIELD_LABEL_STYLE}>
              Display Name
            </label>
            <div className="flex gap-xs">
              <input
                id="detail-display-name"
                type="text"
                required
                maxLength={MAX_DISPLAY_NAME_LENGTH}
                value={displayNameDraft}
                onChange={(e) => {
                  setDisplayNameDraft(e.target.value)
                  if (profileError) setProfileError('')
                  if (actionError) setActionError('')
                }}
                disabled={isBusy}
                aria-invalid={Boolean(profileError)}
                style={{
                  ...ADMIN_INPUT_STYLE,
                  flex: 1,
                  minWidth: 0,
                  borderColor: profileError ? 'var(--color-danger)' : 'var(--color-border)',
                }}
              />
              <button
                type="submit"
                className="btn btn-primary btn-sm"
                disabled={isBusy || displayUnchanged}
                aria-busy={activeMutation === 'profile'}
              >
                {activeMutation === 'profile' ? 'Saving…' : 'Save Profile'}
              </button>
            </div>
            {profileError && (
              <div role="alert" style={ADMIN_FIELD_ERROR_STYLE}>
                {profileError}
              </div>
            )}
          </form>

          {/* Change Role */}
          <div
            style={{
              border: '1px solid var(--color-border-soft)',
              borderRadius: 'var(--radius-sm)',
              padding: 'var(--spacing-md)',
            }}
          >
            <h3 style={{ fontSize: '0.9rem', marginBottom: 4 }}>Change Role</h3>
            <p className="text-muted mb-sm" style={{ fontSize: '0.76rem' }}>
              Changing an operator&apos;s role alters their authorization permissions across the
              AIOps console and API.
            </p>

            <label htmlFor="detail-role-select" style={ADMIN_FIELD_LABEL_STYLE}>
              Assigned Role
            </label>
            <div className="flex gap-xs">
              <select
                id="detail-role-select"
                value={roleDraft}
                onChange={(e) => {
                  setRoleDraft(e.target.value)
                  setConfirmRoleChange(false)
                  if (actionError) setActionError('')
                }}
                disabled={isBusy}
                style={{ ...ADMIN_INPUT_STYLE, flex: 1, minWidth: 0 }}
              >
                {ADMIN_ROLE_OPTIONS.map((opt) => (
                  <option key={opt} value={opt}>
                    {opt}
                  </option>
                ))}
              </select>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setConfirmRoleChange(true)}
                disabled={isBusy || roleUnchanged}
              >
                Review Role Change
              </button>
            </div>

            {confirmRoleChange && !roleUnchanged && (
              <div
                role="region"
                aria-label="Confirm role change"
                className="mt-sm"
                style={{
                  padding: 'var(--spacing-sm)',
                  background: 'rgba(245, 158, 11, 0.08)',
                  border: '1px solid rgba(245, 158, 11, 0.3)',
                  borderRadius: 'var(--radius-sm)',
                }}
              >
                <div style={{ fontSize: '0.78rem', fontWeight: 600, marginBottom: 4 }}>
                  Confirm Role Change: {selectedUser.role} → {roleDraft}
                </div>
                <p className="text-muted" style={{ fontSize: '0.75rem', marginBottom: 8 }}>
                  {getRoleImpactNote(roleDraft)}
                  {isSelf
                    ? ' Self-demotion from your active ADMIN session will be rejected by backend policy.'
                    : ''}
                </p>
                <div className="flex gap-xs">
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={handleConfirmRoleChange}
                    disabled={isBusy}
                    aria-busy={activeMutation === 'role'}
                  >
                    {activeMutation === 'role' ? 'Updating Role…' : 'Confirm Role Change'}
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => {
                      setRoleDraft(selectedUser.role)
                      setConfirmRoleChange(false)
                    }}
                    disabled={isBusy}
                  >
                    Cancel
                  </button>
                </div>
              </div>
            )}
          </div>

          {/* Account Status (Activate / Deactivate) */}
          <div
            style={{
              border: '1px solid var(--color-border-soft)',
              borderRadius: 'var(--radius-sm)',
              padding: 'var(--spacing-md)',
            }}
          >
            <div className="flex-between gap-sm" style={{ flexWrap: 'wrap' }}>
              <div>
                <h3 style={{ fontSize: '0.9rem', marginBottom: 4 }}>Account Access Status</h3>
                <p className="text-muted" style={{ fontSize: '0.76rem' }}>
                  {selectedUser.is_active
                    ? 'Account is active. Deactivation revokes active JWTs immediately.'
                    : 'Account is deactivated and blocked from signing in or using existing JWTs.'}
                </p>
              </div>
              {selectedUser.is_active ? (
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  style={{ color: 'var(--color-danger)', borderColor: 'rgba(239, 68, 68, 0.4)' }}
                  onClick={() => setConfirmDeactivate(true)}
                  disabled={isBusy || confirmDeactivate}
                >
                  Deactivate Account
                </button>
              ) : (
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => handleStatusChange(true)}
                  disabled={isBusy}
                  aria-busy={activeMutation === 'status'}
                >
                  {activeMutation === 'status' ? 'Activating…' : 'Activate Account'}
                </button>
              )}
            </div>

            {confirmDeactivate && selectedUser.is_active && (
              <div
                role="region"
                aria-label="Confirm account deactivation"
                className="mt-sm"
                style={{
                  padding: 'var(--spacing-sm)',
                  background: 'rgba(239, 68, 68, 0.08)',
                  border: '1px solid rgba(239, 68, 68, 0.3)',
                  borderRadius: 'var(--radius-sm)',
                }}
              >
                <div
                  style={{
                    fontSize: '0.78rem',
                    fontWeight: 600,
                    color: 'var(--color-danger)',
                    marginBottom: 4,
                  }}
                >
                  Confirm Deactivation for @{selectedUser.username}
                </div>
                <p className="text-muted" style={{ fontSize: '0.75rem', marginBottom: 8 }}>
                  Existing sessions will be invalidated. Deactivating your own account or the last
                  active ADMIN account is blocked by backend safety rules.
                </p>
                <div className="flex gap-xs">
                  <button
                    type="button"
                    className="btn btn-sm"
                    style={{ background: 'var(--color-danger)', color: '#fff' }}
                    onClick={() => handleStatusChange(false)}
                    disabled={isBusy}
                    aria-busy={activeMutation === 'status'}
                  >
                    {activeMutation === 'status' ? 'Deactivating…' : 'Confirm Deactivation'}
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => setConfirmDeactivate(false)}
                    disabled={isBusy}
                  >
                    Cancel
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Right column: Administrator Password Reset */}
        <form
          onSubmit={handlePasswordResetSubmit}
          noValidate
          style={{
            border: '1px solid var(--color-border-soft)',
            borderRadius: 'var(--radius-sm)',
            padding: 'var(--spacing-md)',
          }}
        >
          <h3 style={{ fontSize: '0.9rem', marginBottom: 4 }}>Administrator Password Reset</h3>
          <p className="text-muted mb-md" style={{ fontSize: '0.76rem', lineHeight: 1.45 }}>
            Set a new password for <span className="text-mono">@{selectedUser.username}</span>.
            This administrative reset invalidates the target operator&apos;s active JWT sessions.
            (To change your own password with your current password, use Change Password in the
            sidebar.)
          </p>

          <div className="mb-md">
            <label htmlFor="admin-reset-new-password" style={ADMIN_FIELD_LABEL_STYLE}>
              New Operator Password
            </label>
            <div className="flex gap-xs">
              <input
                id="admin-reset-new-password"
                name="new_password"
                type={showResetNew ? 'text' : 'password'}
                autoComplete="new-password"
                required
                minLength={MIN_ADMIN_PASSWORD_LENGTH}
                maxLength={MAX_ADMIN_PASSWORD_LENGTH}
                placeholder="12–128 characters"
                value={resetNewPassword}
                onChange={(e) => {
                  setResetNewPassword(e.target.value)
                  if (resetFieldErrors.newPassword || resetFieldErrors.confirmPassword) {
                    setResetFieldErrors({})
                  }
                  if (actionError) setActionError('')
                }}
                disabled={isBusy}
                aria-invalid={Boolean(resetFieldErrors.newPassword)}
                style={{
                  ...ADMIN_INPUT_STYLE,
                  flex: 1,
                  minWidth: 0,
                  borderColor: resetFieldErrors.newPassword
                    ? 'var(--color-danger)'
                    : 'var(--color-border)',
                }}
              />
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setShowResetNew((p) => !p)}
                disabled={isBusy}
                aria-label={showResetNew ? 'Hide new password' : 'Show new password'}
                aria-pressed={showResetNew}
                style={{ flexShrink: 0, padding: '0 12px' }}
              >
                {showResetNew ? 'Hide' : 'Show'}
              </button>
            </div>
            {resetFieldErrors.newPassword && (
              <div role="alert" style={ADMIN_FIELD_ERROR_STYLE}>
                {resetFieldErrors.newPassword}
              </div>
            )}
          </div>

          <div className="mb-md">
            <label htmlFor="admin-reset-confirm-password" style={ADMIN_FIELD_LABEL_STYLE}>
              Confirm New Password
            </label>
            <div className="flex gap-xs">
              <input
                id="admin-reset-confirm-password"
                name="confirm_new_password"
                type={showResetConfirm ? 'text' : 'password'}
                autoComplete="new-password"
                required
                minLength={MIN_ADMIN_PASSWORD_LENGTH}
                maxLength={MAX_ADMIN_PASSWORD_LENGTH}
                placeholder="Re-enter new password"
                value={resetConfirmPassword}
                onChange={(e) => {
                  setResetConfirmPassword(e.target.value)
                  if (resetFieldErrors.confirmPassword) {
                    setResetFieldErrors((p) => ({ ...p, confirmPassword: '' }))
                  }
                  if (actionError) setActionError('')
                }}
                disabled={isBusy}
                aria-invalid={Boolean(resetFieldErrors.confirmPassword)}
                style={{
                  ...ADMIN_INPUT_STYLE,
                  flex: 1,
                  minWidth: 0,
                  borderColor: resetFieldErrors.confirmPassword
                    ? 'var(--color-danger)'
                    : 'var(--color-border)',
                }}
              />
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setShowResetConfirm((p) => !p)}
                disabled={isBusy}
                aria-label={
                  showResetConfirm
                    ? 'Hide confirm new password'
                    : 'Show confirm new password'
                }
                aria-pressed={showResetConfirm}
                style={{ flexShrink: 0, padding: '0 12px' }}
              >
                {showResetConfirm ? 'Hide' : 'Show'}
              </button>
            </div>
            {resetFieldErrors.confirmPassword && (
              <div role="alert" style={ADMIN_FIELD_ERROR_STYLE}>
                {resetFieldErrors.confirmPassword}
              </div>
            )}
          </div>

          <div className="text-dim mb-md" style={{ fontSize: '0.73rem' }}>
            New password must contain 12–128 characters. Password inputs clear automatically on
            submission.
          </div>

          <button
            type="submit"
            className="btn btn-primary btn-sm"
            disabled={isBusy}
            aria-busy={activeMutation === 'password-reset'}
          >
            {activeMutation === 'password-reset' ? 'Resetting Password…' : 'Reset User Password'}
          </button>
        </form>
      </div>
    </section>
  )
}
