import { useCallback, useEffect, useRef, useState } from 'react'
import { createAdminUser } from '../../api/client'
import {
  ADMIN_FIELD_ERROR_STYLE,
  ADMIN_FIELD_LABEL_STYLE,
  ADMIN_INPUT_STYLE,
  ADMIN_ROLE_OPTIONS,
  MAX_DISPLAY_NAME_LENGTH,
  MAX_ADMIN_PASSWORD_LENGTH,
  MAX_USERNAME_LENGTH,
  MIN_ADMIN_PASSWORD_LENGTH,
  MIN_USERNAME_LENGTH,
  formatAdminApiError,
  getFocusableElements,
  validateNewPasswordValue,
} from './adminUiUtils'

const USERNAME_PATTERN = /^[A-Za-z0-9._-]+$/

export default function AdminUserCreateModal({ isOpen, isAdmin, onClose, onCreated }) {
  const [username, setUsername] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [role, setRole] = useState('VIEWER')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [showConfirm, setShowConfirm] = useState(false)
  const [isActive, setIsActive] = useState(true)
  const [fieldErrors, setFieldErrors] = useState({})
  const [submitError, setSubmitError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  const mountedRef = useRef(true)
  const submittingRef = useRef(false)
  const abortControllerRef = useRef(null)
  const dialogRef = useRef(null)
  const usernameInputRef = useRef(null)
  const previousFocusRef = useRef(null)

  const clearSensitiveFields = useCallback(() => {
    setPassword('')
    setConfirmPassword('')
    setShowPassword(false)
    setShowConfirm(false)
  }, [])

  const resetForm = useCallback(() => {
    setUsername('')
    setDisplayName('')
    setRole('VIEWER')
    setIsActive(true)
    clearSensitiveFields()
    setFieldErrors({})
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
    if (!isOpen || !isAdmin) {
      resetForm()
      return undefined
    }

    previousFocusRef.current =
      document.activeElement instanceof HTMLElement ? document.activeElement : null

    const timer = setTimeout(() => {
      if (mountedRef.current) {
        usernameInputRef.current?.focus()
      }
    }, 0)

    return () => {
      clearTimeout(timer)
      const prev = previousFocusRef.current
      previousFocusRef.current = null
      if (prev && prev.isConnected && typeof prev.focus === 'function') {
        prev.focus()
      }
    }
  }, [isAdmin, isOpen, resetForm])

  const handleClose = useCallback(() => {
    if (submittingRef.current) return
    resetForm()
    if (typeof onClose === 'function') {
      onClose()
    }
  }, [onClose, resetForm])

  useEffect(() => {
    if (!isOpen || !isAdmin) return undefined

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
  }, [handleClose, isAdmin, isOpen])

  if (!isOpen || !isAdmin) {
    return null
  }

  const handleSubmit = async (e) => {
    e.preventDefault()
    if (submittingRef.current || !isAdmin) return

    const cleanUsername = username.trim()
    const cleanDisplayName = displayName.trim()
    const cleanRole = String(role || '').trim().toUpperCase()
    const rawPassword = password
    const rawConfirm = confirmPassword

    const nextErrors = {}

    if (!cleanUsername) {
      nextErrors.username = 'Username is required.'
    } else if (
      cleanUsername.length < MIN_USERNAME_LENGTH ||
      cleanUsername.length > MAX_USERNAME_LENGTH ||
      !USERNAME_PATTERN.test(cleanUsername)
    ) {
      nextErrors.username =
        'Username must be 3–64 characters using letters, digits, ".", "_", or "-".'
    }

    if (!cleanDisplayName) {
      nextErrors.displayName = 'Display name is required.'
    } else if (cleanDisplayName.length > MAX_DISPLAY_NAME_LENGTH) {
      nextErrors.displayName = `Display name must not exceed ${MAX_DISPLAY_NAME_LENGTH} characters.`
    }

    if (!ADMIN_ROLE_OPTIONS.includes(cleanRole)) {
      nextErrors.role = 'Role must be ADMIN, ANALYST, or VIEWER.'
    }

    const passwordErr = validateNewPasswordValue(rawPassword, 'Initial password')
    if (passwordErr) {
      nextErrors.password = passwordErr
    }

    if (!rawConfirm) {
      nextErrors.confirmPassword = 'Please confirm the initial password.'
    } else if (rawConfirm !== rawPassword) {
      nextErrors.confirmPassword = 'Password confirmation does not match.'
    }

    if (Object.keys(nextErrors).length > 0) {
      setFieldErrors(nextErrors)
      return
    }

    setFieldErrors({})
    setSubmitError('')
    submittingRef.current = true
    setSubmitting(true)

    const controller = new AbortController()
    abortControllerRef.current = controller

    let createdResponse = null
    try {
      createdResponse = await createAdminUser(
        {
          username: cleanUsername,
          display_name: cleanDisplayName,
          password: rawPassword,
          role: cleanRole,
          is_active: Boolean(isActive),
        },
        { signal: controller.signal }
      )
    } catch (err) {
      if (!mountedRef.current || err?.name === 'AbortError') {
        return
      }
      setSubmitError(formatAdminApiError(err, 'Unable to create operator account.'))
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

    if (createdResponse && mountedRef.current) {
      resetForm()
      if (typeof onCreated === 'function') {
        onCreated(createdResponse)
      }
      if (typeof onClose === 'function') {
        onClose()
      }
    }
  }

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
        aria-labelledby="create-user-modal-title"
        style={{
          width: '100%',
          maxWidth: 500,
          maxHeight: '90vh',
          overflowY: 'auto',
          padding: 'var(--spacing-lg)',
          borderColor: 'var(--color-border)',
          boxShadow: '0 20px 50px rgba(0, 0, 0, 0.45)',
        }}
      >
        <div className="flex-between mb-md" style={{ gap: 'var(--spacing-sm)' }}>
          <div>
            <h2 id="create-user-modal-title" style={{ fontSize: '1.15rem', marginBottom: 4 }}>
              Create Operator Account
            </h2>
            <p className="text-muted" style={{ fontSize: '0.8rem', lineHeight: 1.45 }}>
              Provision a new dashboard user with explicit role permissions and initial password.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={handleClose}
            disabled={submitting}
            aria-label="Close create user dialog"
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
            <label htmlFor="create-user-username" style={ADMIN_FIELD_LABEL_STYLE}>
              Username
            </label>
            <input
              ref={usernameInputRef}
              id="create-user-username"
              name="username"
              type="text"
              autoComplete="off"
              required
              minLength={MIN_USERNAME_LENGTH}
              maxLength={MAX_USERNAME_LENGTH}
              placeholder="e.g. jane.analyst"
              value={username}
              onChange={(e) => {
                setUsername(e.target.value)
                if (fieldErrors.username) setFieldErrors((p) => ({ ...p, username: '' }))
                if (submitError) setSubmitError('')
              }}
              disabled={submitting}
              aria-invalid={Boolean(fieldErrors.username)}
              aria-describedby={fieldErrors.username ? 'create-user-username-err' : undefined}
              style={{
                ...ADMIN_INPUT_STYLE,
                borderColor: fieldErrors.username ? 'var(--color-danger)' : 'var(--color-border)',
              }}
            />
            {fieldErrors.username && (
              <div id="create-user-username-err" role="alert" style={ADMIN_FIELD_ERROR_STYLE}>
                {fieldErrors.username}
              </div>
            )}
          </div>

          <div className="mb-md">
            <label htmlFor="create-user-display-name" style={ADMIN_FIELD_LABEL_STYLE}>
              Display Name
            </label>
            <input
              id="create-user-display-name"
              name="display_name"
              type="text"
              autoComplete="off"
              required
              maxLength={MAX_DISPLAY_NAME_LENGTH}
              placeholder="e.g. Jane Doe"
              value={displayName}
              onChange={(e) => {
                setDisplayName(e.target.value)
                if (fieldErrors.displayName) setFieldErrors((p) => ({ ...p, displayName: '' }))
                if (submitError) setSubmitError('')
              }}
              disabled={submitting}
              aria-invalid={Boolean(fieldErrors.displayName)}
              aria-describedby={fieldErrors.displayName ? 'create-user-display-err' : undefined}
              style={{
                ...ADMIN_INPUT_STYLE,
                borderColor: fieldErrors.displayName
                  ? 'var(--color-danger)'
                  : 'var(--color-border)',
              }}
            />
            {fieldErrors.displayName && (
              <div id="create-user-display-err" role="alert" style={ADMIN_FIELD_ERROR_STYLE}>
                {fieldErrors.displayName}
              </div>
            )}
          </div>

          <div className="grid-2 mb-md">
            <div>
              <label htmlFor="create-user-role" style={ADMIN_FIELD_LABEL_STYLE}>
                Role
              </label>
              <select
                id="create-user-role"
                name="role"
                value={role}
                onChange={(e) => {
                  setRole(e.target.value)
                  if (fieldErrors.role) setFieldErrors((p) => ({ ...p, role: '' }))
                  if (submitError) setSubmitError('')
                }}
                disabled={submitting}
                aria-invalid={Boolean(fieldErrors.role)}
                style={ADMIN_INPUT_STYLE}
              >
                {ADMIN_ROLE_OPTIONS.map((opt) => (
                  <option key={opt} value={opt}>
                    {opt}
                  </option>
                ))}
              </select>
              {fieldErrors.role && (
                <div role="alert" style={ADMIN_FIELD_ERROR_STYLE}>
                  {fieldErrors.role}
                </div>
              )}
            </div>

            <div>
              <label htmlFor="create-user-active" style={ADMIN_FIELD_LABEL_STYLE}>
                Initial Account Status
              </label>
              <select
                id="create-user-active"
                name="is_active"
                value={isActive ? 'true' : 'false'}
                onChange={(e) => setIsActive(e.target.value === 'true')}
                disabled={submitting}
                style={ADMIN_INPUT_STYLE}
              >
                <option value="true">Active (Can Sign In)</option>
                <option value="false">Inactive (Disabled)</option>
              </select>
            </div>
          </div>

          <div className="mb-md">
            <label htmlFor="create-user-password" style={ADMIN_FIELD_LABEL_STYLE}>
              Initial Password
            </label>
            <div className="flex gap-xs">
              <input
                id="create-user-password"
                name="password"
                type={showPassword ? 'text' : 'password'}
                autoComplete="new-password"
                required
                minLength={MIN_ADMIN_PASSWORD_LENGTH}
                maxLength={MAX_ADMIN_PASSWORD_LENGTH}
                placeholder="12–128 characters"
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value)
                  if (fieldErrors.password || fieldErrors.confirmPassword) {
                    setFieldErrors((p) => ({ ...p, password: '', confirmPassword: '' }))
                  }
                  if (submitError) setSubmitError('')
                }}
                disabled={submitting}
                aria-invalid={Boolean(fieldErrors.password)}
                aria-describedby="create-user-password-hint"
                style={{
                  ...ADMIN_INPUT_STYLE,
                  flex: 1,
                  minWidth: 0,
                  borderColor: fieldErrors.password ? 'var(--color-danger)' : 'var(--color-border)',
                }}
              />
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setShowPassword((prev) => !prev)}
                disabled={submitting}
                aria-label={showPassword ? 'Hide initial password' : 'Show initial password'}
                aria-pressed={showPassword}
                style={{ flexShrink: 0, padding: '0 12px' }}
              >
                {showPassword ? 'Hide' : 'Show'}
              </button>
            </div>
            <div
              id="create-user-password-hint"
              className="text-dim"
              style={{ marginTop: 4, fontSize: '0.73rem' }}
            >
              Must be 12–128 characters. Password is never displayed or stored after submission.
            </div>
            {fieldErrors.password && (
              <div role="alert" style={ADMIN_FIELD_ERROR_STYLE}>
                {fieldErrors.password}
              </div>
            )}
          </div>

          <div className="mb-lg">
            <label htmlFor="create-user-confirm-password" style={ADMIN_FIELD_LABEL_STYLE}>
              Confirm Initial Password
            </label>
            <div className="flex gap-xs">
              <input
                id="create-user-confirm-password"
                name="confirm_password"
                type={showConfirm ? 'text' : 'password'}
                autoComplete="new-password"
                required
                minLength={MIN_ADMIN_PASSWORD_LENGTH}
                maxLength={MAX_ADMIN_PASSWORD_LENGTH}
                placeholder="Re-enter initial password"
                value={confirmPassword}
                onChange={(e) => {
                  setConfirmPassword(e.target.value)
                  if (fieldErrors.confirmPassword) {
                    setFieldErrors((p) => ({ ...p, confirmPassword: '' }))
                  }
                  if (submitError) setSubmitError('')
                }}
                disabled={submitting}
                aria-invalid={Boolean(fieldErrors.confirmPassword)}
                style={{
                  ...ADMIN_INPUT_STYLE,
                  flex: 1,
                  minWidth: 0,
                  borderColor: fieldErrors.confirmPassword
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
                  showConfirm
                    ? 'Hide initial password confirmation'
                    : 'Show initial password confirmation'
                }
                aria-pressed={showConfirm}
                style={{ flexShrink: 0, padding: '0 12px' }}
              >
                {showConfirm ? 'Hide' : 'Show'}
              </button>
            </div>
            {fieldErrors.confirmPassword && (
              <div role="alert" style={ADMIN_FIELD_ERROR_STYLE}>
                {fieldErrors.confirmPassword}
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
            >
              {submitting ? 'Creating User…' : 'Create User'}
            </button>
          </div>
        </form>
      </section>
    </div>
  )
}
