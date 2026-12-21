import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import {
  fetchAiopsStatus,
  fetchCurrentUser,
  loginUser,
  logoutUser,
  registerAuthTokenProvider,
  registerUnauthorizedHandler,
} from '../api/client'

export const AUTH_STATES = Object.freeze({
  INITIALIZING: 'initializing',
  AUTH_DISABLED: 'auth_disabled',
  UNAUTHENTICATED: 'unauthenticated',
  AUTHENTICATED: 'authenticated',
  ERROR: 'error',
})

export const DASHBOARD_ROLES = Object.freeze(['ADMIN', 'ANALYST', 'VIEWER'])

const AUTH_TOKEN_STORAGE_KEY = 'aiops_access_token'
const MAX_TIMEOUT_DELAY_MS = 2147483647
const JWT_SHAPE_PATTERN = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/

const AuthContext = createContext(null)

function isDashboardRole(role) {
  return typeof role === 'string' && DASHBOARD_ROLES.includes(role)
}

function normalizeVerifiedUser(rawUser) {
  if (!rawUser || typeof rawUser !== 'object') {
    return null
  }
  const role = typeof rawUser.role === 'string' ? rawUser.role.trim().toUpperCase() : ''
  if (!isDashboardRole(role)) {
    return null
  }
  const username = typeof rawUser.username === 'string' ? rawUser.username.trim() : ''
  if (!username) {
    return null
  }

  return {
    user_id: typeof rawUser.user_id === 'string' ? rawUser.user_id.trim() : null,
    username,
    display_name:
      typeof rawUser.display_name === 'string' && rawUser.display_name.trim()
        ? rawUser.display_name.trim()
        : username,
    role,
    token_version:
      typeof rawUser.token_version === 'number' && Number.isFinite(rawUser.token_version)
        ? rawUser.token_version
        : null,
  }
}

function decodeJwtExpirationMs(token) {
  if (typeof token !== 'string' || !JWT_SHAPE_PATTERN.test(token)) {
    return null
  }

  const parts = token.split('.')
  if (parts.length !== 3 || !parts[1]) {
    return null
  }

  try {
    const normalized = parts[1].replace(/-/g, '+').replace(/_/g, '/')
    const padLength = (4 - (normalized.length % 4)) % 4
    const padded = normalized.padEnd(normalized.length + padLength, '=')
    const binary = atob(padded)
    const bytes = Uint8Array.from(binary, (ch) => ch.charCodeAt(0))
    const jsonText = new TextDecoder().decode(bytes)
    const payload = JSON.parse(jsonText)

    if (
      payload &&
      typeof payload === 'object' &&
      typeof payload.exp === 'number' &&
      Number.isFinite(payload.exp) &&
      payload.exp > 0
    ) {
      return payload.exp * 1000
    }
  } catch {
    return null
  }

  return null
}

function resolveExpiryMs(token, loginPayload) {
  const jwtExpMs = decodeJwtExpirationMs(token)
  if (jwtExpMs !== null) {
    return jwtExpMs
  }
  if (typeof loginPayload?.expires_at === 'string') {
    const parsed = Date.parse(loginPayload.expires_at)
    if (Number.isFinite(parsed) && parsed > 0) {
      return parsed
    }
  }
  if (
    typeof loginPayload?.expires_in_seconds === 'number' &&
    Number.isFinite(loginPayload.expires_in_seconds) &&
    loginPayload.expires_in_seconds > 0
  ) {
    return Date.now() + loginPayload.expires_in_seconds * 1000
  }
  return null
}

function getSessionStorageSafe() {
  try {
    if (typeof window !== 'undefined' && window.sessionStorage) {
      return window.sessionStorage
    }
  } catch {
    return null
  }
  return null
}

function clearStoredToken() {
  const storage = getSessionStorageSafe()
  if (!storage) return
  try {
    storage.removeItem(AUTH_TOKEN_STORAGE_KEY)
  } catch {
    // Ignore storage access failures
  }
}

function writeStoredToken(token) {
  const storage = getSessionStorageSafe()
  if (!storage || typeof token !== 'string' || !token) return
  try {
    storage.setItem(AUTH_TOKEN_STORAGE_KEY, token)
  } catch {
    // Ignore storage quota/access failures; in-memory tokenRef remains usable
  }
}

function readValidatedStoredToken() {
  const storage = getSessionStorageSafe()
  if (!storage) return null

  let raw = null
  try {
    raw = storage.getItem(AUTH_TOKEN_STORAGE_KEY)
  } catch {
    return null
  }

  if (typeof raw !== 'string') {
    return null
  }

  const trimmed = raw.trim()
  if (!trimmed || !JWT_SHAPE_PATTERN.test(trimmed)) {
    clearStoredToken()
    return null
  }

  const expMs = decodeJwtExpirationMs(trimmed)
  if (expMs === null || expMs <= Date.now()) {
    clearStoredToken()
    return null
  }

  return trimmed
}

function formatBootstrapError(err) {
  if (err?.name === 'TimeoutError' || err?.isTimeout) {
    return 'Authentication check timed out while contacting the backend. Please retry.'
  }
  if (err instanceof TypeError) {
    return 'Unable to reach the backend server. Check that FastAPI is running and retry.'
  }
  if (err?.status === 503) {
    return (
      err.message ||
      'Authentication service or backend configuration is temporarily unavailable (HTTP 503).'
    )
  }
  if (typeof err?.status === 'number') {
    return err.message
      ? `${err.message} (HTTP ${err.status})`
      : `Unexpected backend response while checking authentication (HTTP ${err.status}).`
  }
  return err?.message || 'Unable to verify authentication status.'
}

export function AuthProvider({ children }) {
  const [status, setStatus] = useState(AUTH_STATES.INITIALIZING)
  const [user, setUser] = useState(null)
  const [error, setError] = useState(null)

  const mountedRef = useRef(false)
  const tokenRef = useRef(null)
  const statusRef = useRef(AUTH_STATES.INITIALIZING)
  const expiryTimerRef = useRef(null)
  const bootstrapControllerRef = useRef(null)
  const sessionOpIdRef = useRef(0)
  const isLoggingOutRef = useRef(false)

  const updateStatus = useCallback((nextStatus) => {
    statusRef.current = nextStatus
    setStatus(nextStatus)
  }, [])

  const clearExpiryTimer = useCallback(() => {
    if (expiryTimerRef.current !== null) {
      clearTimeout(expiryTimerRef.current)
      expiryTimerRef.current = null
    }
  }, [])

  const abortBootstrap = useCallback(() => {
    if (bootstrapControllerRef.current) {
      bootstrapControllerRef.current.abort()
      bootstrapControllerRef.current = null
    }
  }, [])

  const clearLocalSession = useCallback(
    (nextStatus, nextError = null) => {
      clearExpiryTimer()
      clearStoredToken()
      tokenRef.current = null
      statusRef.current = nextStatus
      if (!mountedRef.current) return
      setUser(null)
      setError(nextError)
      setStatus(nextStatus)
    },
    [clearExpiryTimer]
  )

  const scheduleExpiryTimer = useCallback(
    (expMs, expectedToken) => {
      clearExpiryTimer()
      if (!Number.isFinite(expMs) || !expectedToken) {
        return
      }

      const arm = () => {
        if (!mountedRef.current || tokenRef.current !== expectedToken) {
          return
        }
        const remainingMs = expMs - Date.now()
        if (remainingMs <= 0) {
          sessionOpIdRef.current += 1
          clearLocalSession(
            AUTH_STATES.UNAUTHENTICATED,
            'Your session has expired. Please sign in again.'
          )
          return
        }
        const delayMs = Math.min(remainingMs, MAX_TIMEOUT_DELAY_MS)
        expiryTimerRef.current = setTimeout(() => {
          expiryTimerRef.current = null
          arm()
        }, delayMs)
      }

      arm()
    },
    [clearExpiryTimer, clearLocalSession]
  )

  const runBootstrap = useCallback(async () => {
    abortBootstrap()

    const controller = new AbortController()
    bootstrapControllerRef.current = controller
    const opId = ++sessionOpIdRef.current

    const isActive = () =>
      mountedRef.current &&
      !controller.signal.aborted &&
      sessionOpIdRef.current === opId

    clearExpiryTimer()
    if (mountedRef.current) {
      setError(null)
      updateStatus(AUTH_STATES.INITIALIZING)
    }

    let hadExpiredOrInvalidToken = false

    try {
      const storedToken = readValidatedStoredToken()

      if (storedToken) {
        tokenRef.current = storedToken

        try {
          const meData = await fetchCurrentUser({ signal: controller.signal })
          if (!isActive()) return

          const verifiedUser = normalizeVerifiedUser(meData?.user)
          if (!verifiedUser) {
            clearLocalSession(
              AUTH_STATES.UNAUTHENTICATED,
              'Your account role is not authorized to access this dashboard.'
            )
            return
          }

          setUser(verifiedUser)
          setError(null)
          updateStatus(AUTH_STATES.AUTHENTICATED)

          const expMs = decodeJwtExpirationMs(storedToken)
          scheduleExpiryTimer(expMs, storedToken)
          return
        } catch (err) {
          if (!isActive() || err?.name === 'AbortError') return

          if (err?.status === 401) {
            // Clear rejected token and fall through to auth-mode probe
            clearStoredToken()
            tokenRef.current = null
            setUser(null)
            hadExpiredOrInvalidToken = true
          } else {
            // Preserve non-expired stored token on transient 503/network failure so retryBootstrap can recover
            tokenRef.current = null
            setUser(null)
            setError(formatBootstrapError(err))
            updateStatus(AUTH_STATES.ERROR)
            return
          }
        }
      } else {
        tokenRef.current = null
      }

      try {
        await fetchAiopsStatus({ skipAuth: true, signal: controller.signal })
        if (!isActive()) return

        tokenRef.current = null
        setUser(null)
        setError(null)
        updateStatus(AUTH_STATES.AUTH_DISABLED)
      } catch (probeErr) {
        if (!isActive() || probeErr?.name === 'AbortError') return

        if (probeErr?.status === 401) {
          clearLocalSession(
            AUTH_STATES.UNAUTHENTICATED,
            hadExpiredOrInvalidToken
              ? 'Your session expired or was signed out. Please sign in again.'
              : null
          )
          return
        }

        // Never fall back to auth_disabled on 503, timeout, or network failure
        setUser(null)
        setError(formatBootstrapError(probeErr))
        updateStatus(AUTH_STATES.ERROR)
      }
    } finally {
      if (bootstrapControllerRef.current === controller) {
        bootstrapControllerRef.current = null
      }
    }
  }, [abortBootstrap, clearExpiryTimer, clearLocalSession, scheduleExpiryTimer, updateStatus])

  const handleUnauthorized = useCallback(() => {
    if (!mountedRef.current || isLoggingOutRef.current) {
      return
    }
    if (
      statusRef.current === AUTH_STATES.INITIALIZING ||
      statusRef.current === AUTH_STATES.UNAUTHENTICATED
    ) {
      return
    }

    sessionOpIdRef.current += 1
    clearLocalSession(
      AUTH_STATES.UNAUTHENTICATED,
      'Your session expired or was signed out. Please sign in again.'
    )
  }, [clearLocalSession])

  useEffect(() => {
    mountedRef.current = true
    const unregisterToken = registerAuthTokenProvider(() => tokenRef.current)
    const unregisterUnauthorized = registerUnauthorizedHandler(handleUnauthorized)

    runBootstrap()

    return () => {
      mountedRef.current = false
      sessionOpIdRef.current += 1
      abortBootstrap()
      clearExpiryTimer()
      tokenRef.current = null
      unregisterToken()
      unregisterUnauthorized()
    }
  }, [abortBootstrap, clearExpiryTimer, handleUnauthorized, runBootstrap])

  const login = useCallback(
    async (username, password) => {
      const cleanUsername = typeof username === 'string' ? username.trim() : ''
      const rawPassword = typeof password === 'string' ? password : ''

      if (!cleanUsername || !rawPassword) {
        throw new Error('Username and password are required.')
      }

      abortBootstrap()
      const opId = ++sessionOpIdRef.current
      const isCurrentLoginOp = () =>
        mountedRef.current && sessionOpIdRef.current === opId

      let data
      try {
        data = await loginUser({ username: cleanUsername, password: rawPassword })
      } catch (err) {
        if (!isCurrentLoginOp()) {
          return null
        }
        throw err
      }

      if (!isCurrentLoginOp()) {
        return null
      }

      const accessToken = typeof data?.access_token === 'string' ? data.access_token.trim() : ''
      const verifiedUser = normalizeVerifiedUser(data?.user)

      if (!accessToken || !JWT_SHAPE_PATTERN.test(accessToken)) {
        throw new Error('Authentication succeeded but no valid access token was returned.')
      }
      if (!verifiedUser) {
        throw new Error('Your account role is not authorized to access this dashboard.')
      }

      if (!isCurrentLoginOp()) {
        return null
      }

      writeStoredToken(accessToken)
      tokenRef.current = accessToken
      statusRef.current = AUTH_STATES.AUTHENTICATED
      setUser(verifiedUser)
      setError(null)
      setStatus(AUTH_STATES.AUTHENTICATED)

      const expMs = resolveExpiryMs(accessToken, data)
      scheduleExpiryTimer(expMs, accessToken)

      return {
        user: verifiedUser,
        expiresAt: data?.expires_at ?? null,
      }
    },
    [abortBootstrap, scheduleExpiryTimer]
  )

  const logout = useCallback(async () => {
    abortBootstrap()
    sessionOpIdRef.current += 1
    clearExpiryTimer()

    const prevStatus = statusRef.current
    const activeToken = tokenRef.current || readValidatedStoredToken()
    const hadToken = Boolean(activeToken)
    if (activeToken) {
      tokenRef.current = activeToken
    }

    isLoggingOutRef.current = true
    try {
      if (hadToken) {
        await logoutUser({ timeoutMs: 4000 })
      }
    } catch {
      // Always clear local session state even if server logout fails or token already expired
    } finally {
      isLoggingOutRef.current = false
      const nextStatus =
        !hadToken && prevStatus === AUTH_STATES.AUTH_DISABLED
          ? AUTH_STATES.AUTH_DISABLED
          : AUTH_STATES.UNAUTHENTICATED
      clearLocalSession(nextStatus, null)
    }
  }, [abortBootstrap, clearExpiryTimer, clearLocalSession])

  const completeSessionInvalidation = useCallback(
    (message = 'Your password was updated. Please sign in with your new password.') => {
      abortBootstrap()
      sessionOpIdRef.current += 1
      isLoggingOutRef.current = false
      const safeMessage =
        typeof message === 'string' && message.trim()
          ? message.trim()
          : 'Your session has ended. Please sign in again.'
      clearLocalSession(AUTH_STATES.UNAUTHENTICATED, safeMessage)
    },
    [abortBootstrap, clearLocalSession]
  )

  const retryBootstrap = useCallback(() => {
    if (!mountedRef.current) return Promise.resolve()
    return runBootstrap()
  }, [runBootstrap])

  const role = user?.role ?? null
  const isAuthenticated = status === AUTH_STATES.AUTHENTICATED
  const isAuthDisabled = status === AUTH_STATES.AUTH_DISABLED
  const isInitializing = status === AUTH_STATES.INITIALIZING
  const isError = status === AUTH_STATES.ERROR
  const isAdmin = isAuthenticated && role === 'ADMIN'
  const canManageIncidents =
    isAuthDisabled || (isAuthenticated && (role === 'ADMIN' || role === 'ANALYST'))
  const canRefreshCorrelations =
    isAuthDisabled || (isAuthenticated && (role === 'ADMIN' || role === 'ANALYST'))

  const contextValue = useMemo(
    () => ({
      status,
      user,
      role,
      isAuthenticated,
      isAuthDisabled,
      isInitializing,
      isError,
      isAdmin,
      error,
      canManageIncidents,
      canRefreshCorrelations,
      login,
      logout,
      completeSessionInvalidation,
      retryBootstrap,
    }),
    [
      status,
      user,
      role,
      isAuthenticated,
      isAuthDisabled,
      isInitializing,
      isError,
      isAdmin,
      error,
      canManageIncidents,
      canRefreshCorrelations,
      login,
      logout,
      completeSessionInvalidation,
      retryBootstrap,
    ]
  )

  return <AuthContext.Provider value={contextValue}>{children}</AuthContext.Provider>
}

export function useAuth() {
  const context = useContext(AuthContext)
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider')
  }
  return context
}
