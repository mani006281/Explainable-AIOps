export const ADMIN_ROLE_OPTIONS = Object.freeze(['ADMIN', 'ANALYST', 'VIEWER'])

export const ADMIN_PAGE_SIZE_OPTIONS = Object.freeze([25, 50, 100, 200])

export const DEFAULT_ADMIN_PAGE_LIMIT = 50
export const MAX_ADMIN_LIST_LIMIT = 500
export const MAX_ADMIN_LIST_OFFSET = 10000

export const MIN_ADMIN_PASSWORD_LENGTH = 12
export const MAX_ADMIN_PASSWORD_LENGTH = 128
export const MIN_USERNAME_LENGTH = 3
export const MAX_USERNAME_LENGTH = 64
export const MAX_DISPLAY_NAME_LENGTH = 128

export const ADMIN_FIELD_LABEL_STYLE = {
  display: 'block',
  fontSize: '0.76rem',
  fontWeight: 600,
  color: 'var(--color-text-muted)',
  marginBottom: 5,
}

export const ADMIN_INPUT_STYLE = {
  width: '100%',
  background: 'var(--color-bg)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-sm)',
  color: 'var(--color-text)',
  padding: '8px 11px',
  fontSize: '0.84rem',
  fontFamily: 'var(--font-sans)',
}

export const ADMIN_FIELD_ERROR_STYLE = {
  marginTop: 5,
  fontSize: '0.75rem',
  color: 'var(--color-danger)',
}

export function getRoleBadgeClass(role) {
  switch (String(role || '').toUpperCase()) {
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

export function formatUtcTimestamp(ts) {
  if (!ts) return '—'
  try {
    const d = new Date(ts)
    if (Number.isNaN(d.getTime())) return String(ts)
    return d.toLocaleString('en-IN', {
      timeZone: 'UTC',
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    })
  } catch {
    return String(ts)
  }
}

function isUnsafeServerMessage(message) {
  return /traceback|stack|exception|sql|select\s+|insert\s+|update\s+|delete\s+|file\s+"|internal server|\bak_[0-9a-f]{4,}\.[A-Za-z0-9_-]{8,}|\beyJ[A-Za-z0-9_-]{4,}\.|bearer\s+\S+/i.test(
    message
  )
}

export function sanitizeAdminErrorMessage(raw, fallback) {
  if (typeof raw !== 'string') return fallback
  const singleLine = raw.replace(/\s+/g, ' ').trim()
  if (!singleLine || singleLine.length > 220 || isUnsafeServerMessage(singleLine)) {
    return fallback
  }
  return singleLine
}

export function formatAdminApiError(err, fallback = 'Operation failed. Please try again.') {
  if (err?.name === 'TimeoutError' || err?.isTimeout) {
    return 'Request timed out while contacting the backend. Please try again.'
  }
  if (err instanceof TypeError) {
    return 'Unable to reach the backend server. Check that FastAPI is running.'
  }
  if (err?.status === 401) {
    return 'Your session is no longer valid. Please sign in again.'
  }
  if (err?.status === 403) {
    return 'Administrator permissions (ADMIN) are required for this action.'
  }
  if (err?.status === 404) {
    return sanitizeAdminErrorMessage(err?.message, 'The requested user account was not found.')
  }
  if (err?.status === 409) {
    return sanitizeAdminErrorMessage(
      err?.message,
      'This change conflicts with account safety rules (e.g., duplicate username, self-action, or last active ADMIN).'
    )
  }
  if (err?.status === 400 || err?.status === 422) {
    return sanitizeAdminErrorMessage(
      err?.message,
      'Invalid request input. Verify all required fields and try again.'
    )
  }
  if (err?.status === 503) {
    return 'Authentication service is temporarily unavailable. Please try again shortly.'
  }
  if (typeof err?.status === 'number' && err.status >= 500) {
    return 'A server error occurred while processing the request. Please try again.'
  }
  return sanitizeAdminErrorMessage(err?.message, fallback)
}

export function validateNewPasswordValue(rawPassword, label = 'Password') {
  if (typeof rawPassword !== 'string' || !rawPassword || !rawPassword.trim()) {
    return `${label} is required.`
  }
  if (rawPassword.includes('\0')) {
    return `${label} contains invalid characters.`
  }
  if (rawPassword.length < MIN_ADMIN_PASSWORD_LENGTH) {
    return `${label} must contain at least ${MIN_ADMIN_PASSWORD_LENGTH} characters.`
  }
  if (rawPassword.length > MAX_ADMIN_PASSWORD_LENGTH) {
    return `${label} must not exceed ${MAX_ADMIN_PASSWORD_LENGTH} characters.`
  }
  return ''
}

export function getFocusableElements(container) {
  if (!container) return []
  return Array.from(
    container.querySelectorAll(
      'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], [tabindex]:not([tabindex="-1"]):not([disabled])'
    )
  ).filter((el) => el.getClientRects().length > 0 || el === document.activeElement)
}
