import { useEffect, useRef, useState } from 'react'
import { useAuth } from '../context/AuthContext'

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

function formatLoginError(err) {
  if (err?.name === 'TimeoutError' || err?.isTimeout) {
    return 'Sign-in request timed out. Check backend availability and try again.'
  }
  if (err instanceof TypeError) {
    return 'Unable to reach the backend server. Verify FastAPI is running and try again.'
  }
  if (err?.status === 401) {
    return 'Invalid username or password.'
  }
  if (err?.status === 422) {
    const raw = typeof err?.message === 'string' ? err.message.trim() : ''
    return raw ? raw.slice(0, 200) : 'Please verify your username and password format.'
  }
  if (err?.status === 503) {
    return 'Authentication service is temporarily unavailable. Contact an administrator if this persists.'
  }
  if (typeof err?.message === 'string') {
    const trimmed = err.message.trim()
    if (
      trimmed &&
      (trimmed === 'Username and password are required.' ||
        trimmed === 'Your account role is not authorized to access this dashboard.')
    ) {
      return trimmed
    }
  }
  return 'Unable to sign in right now. Please try again.'
}

export default function LoginPage() {
  const { login, error: authError } = useAuth()

  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [fieldErrors, setFieldErrors] = useState({ username: '', password: '' })
  const [submitError, setSubmitError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  const mountedRef = useRef(true)
  const submittingRef = useRef(false)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  const handleUsernameChange = (e) => {
    setUsername(e.target.value)
    if (fieldErrors.username) {
      setFieldErrors((prev) => ({ ...prev, username: '' }))
    }
    if (submitError) {
      setSubmitError('')
    }
  }

  const handlePasswordChange = (e) => {
    setPassword(e.target.value)
    if (fieldErrors.password) {
      setFieldErrors((prev) => ({ ...prev, password: '' }))
    }
    if (submitError) {
      setSubmitError('')
    }
  }

  const handleSubmit = async (e) => {
    e.preventDefault()
    if (submittingRef.current) return

    const trimmedUsername = username.trim()
    const rawPassword = password

    const nextFieldErrors = {
      username: trimmedUsername ? '' : 'Username is required.',
      password: rawPassword ? '' : 'Password is required.',
    }

    if (nextFieldErrors.username || nextFieldErrors.password) {
      setFieldErrors(nextFieldErrors)
      return
    }

    setFieldErrors({ username: '', password: '' })
    setSubmitError('')
    submittingRef.current = true
    setSubmitting(true)

    try {
      const result = await login(trimmedUsername, rawPassword)
      if (!mountedRef.current || result === null) {
        return
      }
    } catch (err) {
      if (!mountedRef.current) return
      setSubmitError(formatLoginError(err))
    } finally {
      submittingRef.current = false
      if (mountedRef.current) {
        setSubmitting(false)
      }
    }
  }

  const bannerMessage = submitError || authError || ''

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
        aria-labelledby="login-heading"
        style={{
          width: '100%',
          maxWidth: 440,
          padding: 'var(--spacing-xl)',
        }}
      >
        {/* Product Header */}
        <div className="mb-lg">
          <div className="flex-between mb-sm" style={{ flexWrap: 'wrap', gap: 'var(--spacing-xs)' }}>
            <div className="flex-center gap-sm">
              <span aria-hidden="true" style={{ fontSize: '1.35rem' }}>⚡</span>
              <span
                style={{
                  fontWeight: 700,
                  fontSize: '0.95rem',
                  color: 'var(--color-text)',
                  letterSpacing: '-0.01em',
                }}
              >
                Explainable AIOps
              </span>
            </div>
            <span className="badge badge-info">Operator Sign In</span>
          </div>

          <h1 id="login-heading" style={{ fontSize: '1.35rem', marginBottom: 'var(--spacing-xs)' }}>
            Sign in to AIOps Console
          </h1>
          <p className="text-muted" style={{ fontSize: '0.84rem', lineHeight: 1.5 }}>
            Authenticate with your operator credentials to monitor LSTM anomalies, explore logs,
            and manage incidents.
          </p>
        </div>

        {/* Auth / Submission Error Banner */}
        {bannerMessage && (
          <div className="error-banner" role="alert" aria-live="assertive">
            <span aria-hidden="true">⚠</span>
            <span>{bannerMessage}</span>
          </div>
        )}

        {/* Login Form */}
        <form onSubmit={handleSubmit} noValidate>
          <div className="mb-md">
            <label htmlFor="login-username" style={FIELD_LABEL_STYLE}>
              Username
            </label>
            <input
              id="login-username"
              name="username"
              type="text"
              autoComplete="username"
              required
              maxLength={64}
              placeholder="Enter operator username"
              value={username}
              onChange={handleUsernameChange}
              disabled={submitting}
              aria-invalid={Boolean(fieldErrors.username)}
              aria-describedby={fieldErrors.username ? 'login-username-error' : undefined}
              style={{
                ...INPUT_STYLE,
                borderColor: fieldErrors.username ? 'var(--color-danger)' : 'var(--color-border)',
              }}
            />
            {fieldErrors.username && (
              <div
                id="login-username-error"
                role="alert"
                style={{
                  marginTop: 6,
                  fontSize: '0.76rem',
                  color: 'var(--color-danger)',
                }}
              >
                {fieldErrors.username}
              </div>
            )}
          </div>

          <div className="mb-lg">
            <label htmlFor="login-password" style={FIELD_LABEL_STYLE}>
              Password
            </label>
            <div className="flex gap-xs">
              <input
                id="login-password"
                name="password"
                type={showPassword ? 'text' : 'password'}
                autoComplete="current-password"
                required
                maxLength={128}
                placeholder="Enter password"
                value={password}
                onChange={handlePasswordChange}
                disabled={submitting}
                aria-invalid={Boolean(fieldErrors.password)}
                aria-describedby={fieldErrors.password ? 'login-password-error' : undefined}
                style={{
                  ...INPUT_STYLE,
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
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                aria-pressed={showPassword}
                style={{ flexShrink: 0, padding: '0 12px' }}
              >
                {showPassword ? 'Hide' : 'Show'}
              </button>
            </div>
            {fieldErrors.password && (
              <div
                id="login-password-error"
                role="alert"
                style={{
                  marginTop: 6,
                  fontSize: '0.76rem',
                  color: 'var(--color-danger)',
                }}
              >
                {fieldErrors.password}
              </div>
            )}
          </div>

          <button
            type="submit"
            className="btn btn-primary"
            disabled={submitting}
            aria-busy={submitting}
            style={{
              width: '100%',
              justifyContent: 'center',
              padding: '10px 16px',
              fontSize: '0.88rem',
              opacity: submitting ? 0.8 : 1,
            }}
          >
            {submitting ? (
              <>
                <span
                  className="spinner"
                  aria-hidden="true"
                  style={{ width: 15, height: 15, borderWidth: 2, margin: 0 }}
                />
                <span>Signing in…</span>
              </>
            ) : (
              'Sign In'
            )}
          </button>
        </form>

        {/* Role Scope Guidance */}
        <div className="disclaimer-box mt-lg">
          <strong>Role Access:</strong> Authorized operator sessions support{' '}
          <span className="text-mono">ADMIN</span>,{' '}
          <span className="text-mono">ANALYST</span>, and{' '}
          <span className="text-mono">VIEWER</span> dashboard permissions.
        </div>
      </section>
    </main>
  )
}
