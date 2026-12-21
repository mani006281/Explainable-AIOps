import { useCallback, useEffect, useRef, useState } from 'react'
import { changeOwnPassword } from '../api/client'
import { DASHBOARD_ROLES, useAuth } from '../context/AuthContext'

const MIN_NEW_PASSWORD_LENGTH = 12
const MAX_PASSWORD_LENGTH = 128

const FIELD_LABEL_STYLE = {
  display: 'block',
  fontSize: '0.78rem',
  fontWeight: 600,
  color: 'var(--color-text-muted)',
  marginBottom: 6,
}

const INPUT_STYLE = {
  width: '100%',
  background: 'var(--color-bg)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-sm)',
  color: 'var(--color-text)',
  padding: '9px 12px',
  fontSize: '0.86rem',
  fontFamily: 'var(--font-sans)',
}

const FIELD_ERROR_STYLE = {
  marginTop: 6,
  fontSize: '0.76rem',
  color: 'var(--color-danger)',
}

const SAFE_CLIENT_MESSAGES = new Set([
  'Current password is required.',
  'New password must not be empty.',
  'New password contains invalid characters.',
  'New password must contain at least 12 characters.',
  'New password must not exceed 128 characters.',
])

function isUnsafeServerMessage(message) {
  return /traceback|stack|exception|sql|select\s+|insert\s+|update\s+|delete\s+|file\s+"|internal server/i.test(
    message
  )
}

function sanitizeSafeMessage(raw, fallback) {
  if (typeof raw !== 'string') return fallback
  const singleLine = raw.replace(/\s+/g, ' ').trim()
  if (!singleLine || singleLine.length > 200 || isUnsafeServerMessage(singleLine)) {
    return fallback
  }
  return singleLine
}

function formatPasswordChangeError(err) {
  if (err?.name === 'TimeoutError' || err?.isTimeout) {
    return 'Password update timed out. Check backend availability and try again.'
  }
  if (err instanceof TypeError) {
    return 'Unable to reach the backend server. Verify FastAPI is running and try again.'
  }
  if (err?.status === 400) {
    const raw = typeof err?.message === 'string' ? err.message.trim() : ''
    if (/current password/i.test(raw)) {
      return 'Current password is incorrect. Please check and try again.'
    }
    return sanitizeSafeMessage(
      raw,
      'Unable to update password. Check your current password and new password requirements.'
    )
  }
  if (err?.status === 401) {
    return 'Your session has expired or is no longer valid. Please sign in again.'
  }
  if (err?.status === 403) {
    return 'Your account is not permitted to change this password.'
  }
  if (err?.status === 422) {
    return sanitizeSafeMessage(
      err?.message,
      'Please verify your password input (new password must be 12–128 characters).'
    )
  }
  if (err?.status === 503) {
    return 'Authentication service is temporarily unavailable. Please try again shortly.'
  }
  if (typeof err?.status === 'number' && err.status >= 500) {
    return 'Unable to update password due to a server error. Please try again.'
  }
  if (typeof err?.message === 'string' && SAFE_CLIENT_MESSAGES.has(err.message.trim())) {
    return err.message.trim()
  }
  return 'Unable to update password right now. Please try again.'
}

function getFocusableElements(container) {
  if (!container) return []
  return Array.from(
    container.querySelectorAll(
      'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], [tabindex]:not([tabindex="-1"]):not([disabled])'
    )
  ).filter((el) => el.getClientRects().length > 0 || el === document.activeElement)
}

export default function ChangePasswordModal({ isOpen, onClose }) {
  const { isAuthenticated, isAuthDisabled, role, user, completeSessionInvalidation } = useAuth()

  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [showCurrent, setShowCurrent] = useState(false)
  const [showNew, setShowNew] = useState(false)
  const [showConfirm, setShowConfirm] = useState(false)
  const [fieldErrors, setFieldErrors] = useState({
    current: '',
    next: '',
    confirm: '',
  })
  const [submitError, setSubmitError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  const mountedRef = useRef(true)
  const submittingRef = useRef(false)
  const abortControllerRef = useRef(null)
  const dialogRef = useRef(null)
  const currentInputRef = useRef(null)
  const previousFocusRef = useRef(null)

  const canChangePassword =
    isAuthenticated && !isAuthDisabled && DASHBOARD_ROLES.includes(role)

  const clearSensitiveFields = useCallback(() => {
    setCurrentPassword('')
    setNewPassword('')
    setConfirmPassword('')
    setShowCurrent(false)
    setShowNew(false)
    setShowConfirm(false)
  }, [])

  const resetModalState = useCallback(() => {
    clearSensitiveFields()
    setFieldErrors({ current: '', next: '', confirm: '' })
    setSubmitError('')
  }, [clearSensitiveFields])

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

  useEffect(() => {
    if (!isOpen || !canChangePassword) {
      resetModalState()
      return undefined
    }

    previousFocusRef.current =
      document.activeElement instanceof HTMLElement ? document.activeElement : null

    const focusTimer = setTimeout(() => {
      if (mountedRef.current) {
        currentInputRef.current?.focus()
      }
    }, 0)

    return () => {
      clearTimeout(focusTimer)
      const prev = previousFocusRef.current
      previousFocusRef.current = null
      if (prev && prev.isConnected && typeof prev.focus === 'function') {
        prev.focus()
      }
    }
  }, [canChangePassword, isOpen, resetModalState])

  const handleClose = useCallback(() => {
    if (submittingRef.current) return
    resetModalState()
    if (typeof onClose === 'function') {
      onClose()
    }
  }, [onClose, resetModalState])

  useEffect(() => {
    if (!isOpen || !canChangePassword) return undefined

    const handleKeyDown = (e) => {
      if (e.key === 'Escape') {
        if (!submittingRef.current) {
          e.preventDefault()
          handleClose()
        }
        return
      }

      if (e.key === 'Tab' && dialogRef.current) {
        const focusables = getFocusableElements(dialogRef.current)
        if (focusables.length === 0) return

        const first = focusables[0]
        const last = focusables[focusables.length - 1]
        if (e.shiftKey) {
          if (
            document.activeElement === first ||
            !dialogRef.current.contains(document.activeElement)
          ) {
            e.preventDefault()
            last.focus()
          }
        } else if (
          document.activeElement === last ||
          !dialogRef.current.contains(document.activeElement)
        ) {
          e.preventDefault()
          first.focus()
        }
      }
    }

    document.addEventListener('keydown', handleKeyDown)
    return () => document.removeEventListener('keydown', handleKeyDown)
  }, [canChangePassword, handleClose, isOpen])

  if (!isOpen || !canChangePassword) {
    return null
  }

  const handleCurrentChange = (e) => {
    setCurrentPassword(e.target.value)
    if (fieldErrors.current) {
      setFieldErrors((prev) => ({ ...prev, current: '' }))
    }
    if (submitError) {
      setSubmitError('')
    }
  }

  const handleNewChange = (e) => {
    setNewPassword(e.target.value)
    if (fieldErrors.next || fieldErrors.confirm) {
      setFieldErrors((prev) => ({ ...prev, next: '', confirm: '' }))
    }
    if (submitError) {
      setSubmitError('')
    }
  }

  const handleConfirmChange = (e) => {
    setConfirmPassword(e.target.value)
    if (fieldErrors.confirm) {
      setFieldErrors((prev) => ({ ...prev, confirm: '' }))
    }
    if (submitError) {
      setSubmitError('')
    }
  }

  const handleSubmit = async (e) => {
    e.preventDefault()
    if (submittingRef.current || !canChangePassword) return

    const rawCurrent = currentPassword
    const rawNew = newPassword
    const rawConfirm = confirmPassword

    const nextErrors = {
      current: '',
      next: '',
      confirm: '',
    }

    // Current password intentionally allows legacy passwords shorter than 12 chars
    if (!rawCurrent) {
      nextErrors.current = 'Current password is required.'
    }

    if (!rawNew || !rawNew.trim()) {
      nextErrors.next = 'New password is required.'
    } else if (rawNew.includes('\0')) {
      nextErrors.next = 'New password contains invalid characters.'
    } else if (rawNew.length < MIN_NEW_PASSWORD_LENGTH) {
      nextErrors.next = `New password must contain at least ${MIN_NEW_PASSWORD_LENGTH} characters.`
    } else if (rawNew.length > MAX_PASSWORD_LENGTH) {
      nextErrors.next = `New password must not exceed ${MAX_PASSWORD_LENGTH} characters.`
    }

    if (!rawConfirm) {
      nextErrors.confirm = 'Please confirm your new password.'
    } else if (rawConfirm !== rawNew) {
      nextErrors.confirm = 'New password confirmation does not match.'
    }

    if (nextErrors.current || nextErrors.next || nextErrors.confirm) {
      setFieldErrors(nextErrors)
      return
    }

    setFieldErrors({ current: '', next: '', confirm: '' })
    setSubmitError('')
    submittingRef.current = true
    setSubmitting(true)

    const controller = new AbortController()
    abortControllerRef.current = controller

    let succeeded = false
    try {
      await changeOwnPassword(
        {
          current_password: rawCurrent,
          new_password: rawNew,
        },
        { signal: controller.signal }
      )
      succeeded = true
    } catch (err) {
      if (!mountedRef.current || err?.name === 'AbortError') {
        return
      }
      setSubmitError(formatPasswordChangeError(err))
    } finally {
      if (abortControllerRef.current === controller) {
        abortControllerRef.current = null
      }
      submittingRef.current = false
      if (mountedRef.current) {
        clearSensitiveFields()
        setSubmitting(false)
      }
    }

    if (succeeded && mountedRef.current) {
      resetModalState()
      if (typeof onClose === 'function') {
        onClose()
      }
      completeSessionInvalidation(
        'Your password was updated successfully. Please sign in again with your new password.'
      )
    }
  }

  const operatorLabel =
    typeof user?.username === 'string' && user.username.trim()
      ? `@${user.username.trim()}`
      : 'your account'

  return (
    <div
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget && !submitting) {
          handleClose()
        }
      }}
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 1000,
        background: 'rgba(10, 12, 18, 0.78)',
        backdropFilter: 'blur(3px)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: 'var(--spacing-md)',
      }}
    >
      <section
        ref={dialogRef}
        className="card"
        role="dialog"
        aria-modal="true"
        aria-labelledby="change-password-title"
        aria-describedby="change-password-desc"
        style={{
          width: '100%',
          maxWidth: 460,
          maxHeight: '90vh',
          overflowY: 'auto',
          padding: 'var(--spacing-lg)',
          borderColor: 'var(--color-border)',
          boxShadow: '0 20px 50px rgba(0, 0, 0, 0.45)',
        }}
      >
        <div className="flex-between mb-md" style={{ gap: 'var(--spacing-sm)' }}>
          <div>
            <h2 id="change-password-title" style={{ fontSize: '1.15rem', marginBottom: 4 }}>
              Change Password
            </h2>
            <p
              id="change-password-desc"
              className="text-muted"
              style={{ fontSize: '0.8rem', lineHeight: 1.45 }}
            >
              Update password for <span className="text-mono">{operatorLabel}</span>. Changing your
              password ends your active session and requires signing in again.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={handleClose}
            disabled={submitting}
            aria-label="Close change password dialog"
            style={{ flexShrink: 0, alignSelf: 'flex-start' }}
          >
            ✕
          </button>
        </div>

        {submitError && (
          <div className="error-banner" role="alert" aria-live="assertive">
            <span aria-hidden="true">⚠</span>
            <span>{submitError}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} noValidate>
          <div className="mb-md">
            <label htmlFor="change-pw-current" style={FIELD_LABEL_STYLE}>
              Current Password
            </label>
            <div className="flex gap-xs">
              <input
                ref={currentInputRef}
                id="change-pw-current"
                name="current_password"
                type={showCurrent ? 'text' : 'password'}
                autoComplete="current-password"
                required
                maxLength={MAX_PASSWORD_LENGTH}
                placeholder="Enter current password"
                value={currentPassword}
                onChange={handleCurrentChange}
                disabled={submitting}
                aria-invalid={Boolean(fieldErrors.current)}
                aria-describedby={fieldErrors.current ? 'change-pw-current-error' : undefined}
                style={{
                  ...INPUT_STYLE,
                  flex: 1,
                  minWidth: 0,
                  borderColor: fieldErrors.current
                    ? 'var(--color-danger)'
                    : 'var(--color-border)',
                }}
              />
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setShowCurrent((prev) => !prev)}
                disabled={submitting}
                aria-label={showCurrent ? 'Hide current password' : 'Show current password'}
                aria-pressed={showCurrent}
                style={{ flexShrink: 0, padding: '0 12px' }}
              >
                {showCurrent ? 'Hide' : 'Show'}
              </button>
            </div>
            {fieldErrors.current && (
              <div id="change-pw-current-error" role="alert" style={FIELD_ERROR_STYLE}>
                {fieldErrors.current}
              </div>
            )}
          </div>

          <div className="mb-md">
            <label htmlFor="change-pw-new" style={FIELD_LABEL_STYLE}>
              New Password
            </label>
            <div className="flex gap-xs">
              <input
                id="change-pw-new"
                name="new_password"
                type={showNew ? 'text' : 'password'}
                autoComplete="new-password"
                required
                minLength={MIN_NEW_PASSWORD_LENGTH}
                maxLength={MAX_PASSWORD_LENGTH}
                placeholder="Enter new password (12–128 characters)"
                value={newPassword}
                onChange={handleNewChange}
                disabled={submitting}
                aria-invalid={Boolean(fieldErrors.next)}
                aria-describedby={
                  fieldErrors.next ? 'change-pw-new-hint change-pw-new-error' : 'change-pw-new-hint'
                }
                style={{
                  ...INPUT_STYLE,
                  flex: 1,
                  minWidth: 0,
                  borderColor: fieldErrors.next ? 'var(--color-danger)' : 'var(--color-border)',
                }}
              />
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setShowNew((prev) => !prev)}
                disabled={submitting}
                aria-label={showNew ? 'Hide new password' : 'Show new password'}
                aria-pressed={showNew}
                style={{ flexShrink: 0, padding: '0 12px' }}
              >
                {showNew ? 'Hide' : 'Show'}
              </button>
            </div>
            <div
              id="change-pw-new-hint"
              className="text-dim"
              style={{ marginTop: 5, fontSize: '0.73rem' }}
            >
              Must contain 12–128 characters.
            </div>
            {fieldErrors.next && (
              <div id="change-pw-new-error" role="alert" style={FIELD_ERROR_STYLE}>
                {fieldErrors.next}
              </div>
            )}
          </div>

          <div className="mb-lg">
            <label htmlFor="change-pw-confirm" style={FIELD_LABEL_STYLE}>
              Confirm New Password
            </label>
            <div className="flex gap-xs">
              <input
                id="change-pw-confirm"
                name="confirm_new_password"
                type={showConfirm ? 'text' : 'password'}
                autoComplete="new-password"
                required
                minLength={MIN_NEW_PASSWORD_LENGTH}
                maxLength={MAX_PASSWORD_LENGTH}
                placeholder="Re-enter new password"
                value={confirmPassword}
                onChange={handleConfirmChange}
                disabled={submitting}
                aria-invalid={Boolean(fieldErrors.confirm)}
                aria-describedby={fieldErrors.confirm ? 'change-pw-confirm-error' : undefined}
                style={{
                  ...INPUT_STYLE,
                  flex: 1,
                  minWidth: 0,
                  borderColor: fieldErrors.confirm
                    ? 'var(--color-danger)'
                    : 'var(--color-border)',
                }}
              />
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setShowConfirm((prev) => !prev)}
                disabled={submitting}
                aria-label={
                  showConfirm ? 'Hide confirm new password' : 'Show confirm new password'
                }
                aria-pressed={showConfirm}
                style={{ flexShrink: 0, padding: '0 12px' }}
              >
                {showConfirm ? 'Hide' : 'Show'}
              </button>
            </div>
            {fieldErrors.confirm && (
              <div id="change-pw-confirm-error" role="alert" style={FIELD_ERROR_STYLE}>
                {fieldErrors.confirm}
              </div>
            )}
          </div>

          <div className="flex gap-sm" style={{ justifyContent: 'flex-end' }}>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={handleClose}
              disabled={submitting}
            >
              Cancel
            </button>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={submitting}
              aria-busy={submitting}
              style={{ opacity: submitting ? 0.8 : 1 }}
            >
              {submitting ? (
                <>
                  <span
                    className="spinner"
                    aria-hidden="true"
                    style={{ width: 14, height: 14, borderWidth: 2, margin: 0 }}
                  />
                  <span>Updating Password…</span>
                </>
              ) : (
                'Update Password'
              )}
            </button>
          </div>
        </form>
      </section>
    </div>
  )
}
