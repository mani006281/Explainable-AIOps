// API base URL — in development Vite proxies /health and /aiops to FastAPI
// In production build, set VITE_API_BASE_URL env variable
const RAW_BASE_URL = typeof import.meta.env.VITE_API_BASE_URL === 'string'
  ? import.meta.env.VITE_API_BASE_URL.trim()
  : ''
const BASE_URL = RAW_BASE_URL.replace(/\/+$/, '')

const DEFAULT_TIMEOUT_MS = 8000

const LOG_QUERY_KEYS = [
  'q',
  'severity',
  'service',
  'endpoint',
  'request_id',
  'start_time',
  'end_time',
  'sort_by',
  'sort_order',
  'limit',
  'offset',
]

const INCIDENT_QUERY_KEYS = [
  'limit',
  'offset',
  'status',
  'severity',
]

const INCIDENT_LOG_QUERY_KEYS = [
  'correlation_type',
  'refresh',
  'window_seconds',
  'limit',
  'offset',
]

const MAX_INCIDENT_DESCRIPTION_LENGTH = 500
const LOGIN_ENDPOINT_PATH = '/aiops/auth/login'

let authTokenProvider = null
let unauthorizedHandler = null

export function registerAuthTokenProvider(provider) {
  if (typeof provider === 'function') {
    authTokenProvider = provider
    return () => {
      if (authTokenProvider === provider) {
        authTokenProvider = null
      }
    }
  }
  authTokenProvider = null
  return () => {}
}

export function registerUnauthorizedHandler(handler) {
  if (typeof handler === 'function') {
    unauthorizedHandler = handler
    return () => {
      if (unauthorizedHandler === handler) {
        unauthorizedHandler = null
      }
    }
  }
  unauthorizedHandler = null
  return () => {}
}

function readAuthToken() {
  if (typeof authTokenProvider !== 'function') {
    return null
  }
  try {
    const token = authTokenProvider()
    if (typeof token === 'string') {
      const trimmed = token.trim()
      return trimmed || null
    }
  } catch {
    // Ignore provider lookup errors so requests fail safely without masking transport state
  }
  return null
}

function notifyUnauthorized(details) {
  if (typeof unauthorizedHandler !== 'function') {
    return
  }
  try {
    unauthorizedHandler(details)
  } catch {
    // Prevent callback failures from masking the original 401 response/error
  }
}

function normalizeApiPath(url) {
  if (typeof url !== 'string') return ''
  let target = url
  if (BASE_URL && target.startsWith(BASE_URL)) {
    target = target.slice(BASE_URL.length)
  }
  let pathname = ''
  try {
    pathname = new URL(target, 'http://localhost').pathname
  } catch {
    pathname = target.split('?')[0].split('#')[0]
  }
  return pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname
}

function isAiopsEndpoint(apiPath) {
  return apiPath === '/aiops' || apiPath.startsWith('/aiops/')
}

function isLoginEndpoint(apiPath) {
  return apiPath === LOGIN_ENDPOINT_PATH
}

function mergeHeaders(baseHeaders, extraHeaders) {
  if (!baseHeaders && !extraHeaders) return undefined
  const merged = baseHeaders instanceof Headers
    ? new Headers(baseHeaders)
    : new Headers(baseHeaders || undefined)
  if (extraHeaders) {
    const extra = extraHeaders instanceof Headers
      ? extraHeaders
      : new Headers(extraHeaders)
    extra.forEach((value, key) => {
      merged.set(key, value)
    })
  }
  return merged
}

function hasAnyHeader(headers) {
  if (!(headers instanceof Headers)) return false
  return !headers.entries().next().done
}

function createAbortError(message = 'Request aborted') {
  if (typeof DOMException !== 'undefined') {
    return new DOMException(message, 'AbortError')
  }
  const err = new Error(message)
  err.name = 'AbortError'
  return err
}

function createTimeoutError(timeoutMs) {
  const err = new Error(`Request timed out after ${timeoutMs}ms`)
  err.name = 'TimeoutError'
  err.isTimeout = true
  return err
}

async function fetchWithTimeout(url, options = {}) {
  const {
    signal: externalSignal,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    skipAuth = false,
    headers: rawHeaders,
    ...fetchOptions
  } = options

  if (externalSignal?.aborted) {
    throw externalSignal.reason instanceof Error
      ? externalSignal.reason
      : createAbortError()
  }

  const apiPath = normalizeApiPath(url)
  const aiopsRoute = isAiopsEndpoint(apiPath)
  const loginRoute = isLoginEndpoint(apiPath)
  const shouldSkipAuth = Boolean(skipAuth)

  const headers = mergeHeaders(rawHeaders) || new Headers()
  if (aiopsRoute && !loginRoute && !shouldSkipAuth && !headers.has('Authorization')) {
    const token = readAuthToken()
    if (token) {
      headers.set('Authorization', `Bearer ${token}`)
    }
  }

  const requestInit = {
    ...fetchOptions,
    signal: undefined,
  }
  if (hasAnyHeader(headers)) {
    requestInit.headers = headers
  }

  const controller = new AbortController()
  let timedOut = false

  const onExternalAbort = () => {
    controller.abort(externalSignal.reason)
  }

  if (externalSignal) {
    externalSignal.addEventListener('abort', onExternalAbort, { once: true })
  }

  const timer = setTimeout(() => {
    timedOut = true
    controller.abort()
  }, timeoutMs)

  try {
    const res = await fetch(url, { ...requestInit, signal: controller.signal })
    if (res.status === 401 && aiopsRoute && !loginRoute && !shouldSkipAuth) {
      notifyUnauthorized({
        status: res.status,
        path: apiPath,
      })
    }
    return res
  } catch (err) {
    if (timedOut) {
      throw createTimeoutError(timeoutMs)
    }
    if (externalSignal?.aborted && err?.name !== 'AbortError') {
      throw createAbortError()
    }
    throw err
  } finally {
    clearTimeout(timer)
    if (externalSignal) {
      externalSignal.removeEventListener('abort', onExternalAbort)
    }
  }
}

function extractValidationMessages(detailList) {
  return detailList
    .map((item) => {
      if (typeof item === 'string') return item.trim()
      if (item && typeof item === 'object') {
        const loc = Array.isArray(item.loc)
          ? item.loc.filter((part) => part !== 'query' && part !== 'body').join('.')
          : ''
        const msg = typeof item.msg === 'string' ? item.msg.trim() : ''
        if (loc && msg) return `${loc}: ${msg}`
        if (msg) return msg
      }
      return ''
    })
    .filter(Boolean)
}

export async function parseApiError(input, fallbackMessage = 'Request failed') {
  if (input && typeof input.status === 'number' && typeof input.text === 'function') {
    const httpFallback = `HTTP ${input.status}${input.statusText ? ` ${input.statusText}` : ''}`
    let rawText = ''
    try {
      rawText = await input.text()
    } catch {
      return httpFallback
    }

    const trimmed = rawText.trim()
    if (!trimmed) {
      return httpFallback
    }

    try {
      const data = JSON.parse(trimmed)
      if (data && typeof data === 'object') {
        if (typeof data.detail === 'string' && data.detail.trim()) {
          return data.detail.trim()
        }
        if (Array.isArray(data.detail)) {
          const messages = extractValidationMessages(data.detail)
          if (messages.length > 0) return messages.join('; ')
        }
        if (data.detail && typeof data.detail === 'object') {
          if (typeof data.detail.message === 'string' && data.detail.message.trim()) {
            return data.detail.message.trim()
          }
          if (typeof data.detail.msg === 'string' && data.detail.msg.trim()) {
            return data.detail.msg.trim()
          }
        }
        if (typeof data.message === 'string' && data.message.trim()) {
          return data.message.trim()
        }
      }
    } catch {
      // Fall back to bounded plain-text response if non-HTML
    }

    if (!trimmed.startsWith('<')) {
      return trimmed.slice(0, 200)
    }
    return httpFallback
  }

  if (input && typeof input === 'object') {
    if (input.name === 'AbortError') {
      return 'Request was cancelled.'
    }
    if (input.name === 'TimeoutError' || input.isTimeout) {
      return input.message || 'Request timed out. Please try again.'
    }
    if (input instanceof TypeError) {
      return 'Unable to reach the backend server. Check that FastAPI is running.'
    }
    if (typeof input.message === 'string' && input.message.trim()) {
      return input.message.trim()
    }
  }

  if (typeof input === 'string' && input.trim()) {
    return input.trim()
  }

  return fallbackMessage
}

function buildSearchParams(params, allowedKeys) {
  const searchParams = new URLSearchParams()
  if (!params || typeof params !== 'object') {
    return searchParams
  }

  for (const key of allowedKeys) {
    const value = params[key]
    if (value === undefined || value === null) continue

    if (typeof value === 'string') {
      const trimmed = value.trim()
      if (trimmed !== '') {
        searchParams.set(key, trimmed)
      }
    } else if (typeof value === 'number') {
      if (Number.isFinite(value)) {
        searchParams.set(key, String(value))
      }
    } else if (typeof value === 'boolean' && key === 'refresh') {
      searchParams.set(key, String(value))
    }
  }

  return searchParams
}

function normalizeIncidentId(incidentId) {
  const cleanedId = typeof incidentId === 'string'
    ? incidentId.trim()
    : String(incidentId ?? '').trim()

  if (!cleanedId) {
    throw new Error('incidentId is required')
  }
  return cleanedId
}

function buildRequestOptions(options = {}, extraFetchOptions = {}) {
  const reqOptions = { ...extraFetchOptions }
  if (options?.signal !== undefined) {
    reqOptions.signal = options.signal
  }
  if (
    typeof options?.timeoutMs === 'number' &&
    Number.isFinite(options.timeoutMs) &&
    options.timeoutMs > 0
  ) {
    reqOptions.timeoutMs = options.timeoutMs
  }
  if (extraFetchOptions?.skipAuth === true || options?.skipAuth === true) {
    reqOptions.skipAuth = true
  }
  if (reqOptions.method === undefined && typeof options?.method === 'string' && options.method.trim()) {
    reqOptions.method = options.method.trim()
  }
  if (reqOptions.body === undefined && options?.body !== undefined) {
    reqOptions.body = options.body
  }
  const mergedHeaders = mergeHeaders(extraFetchOptions?.headers, options?.headers)
  if (mergedHeaders) {
    reqOptions.headers = mergedHeaders
  }
  return reqOptions
}

async function readJsonOrThrow(res) {
  if (!res.ok) {
    const message = await parseApiError(res, `HTTP ${res.status}`)
    const err = new Error(message)
    err.status = res.status
    const requestId = res.headers && typeof res.headers.get === 'function'
      ? res.headers.get('X-Request-ID')
      : null
    if (requestId) {
      err.requestId = requestId
    }
    throw err
  }
  return res.json()
}

export async function fetchHealth(options = {}) {
  const res = await fetchWithTimeout(`${BASE_URL}/health`, buildRequestOptions(options))
  return readJsonOrThrow(res)
}

export async function loginUser(credentials = {}, options = {}) {
  const rawUsername = credentials && typeof credentials === 'object' ? credentials.username : undefined
  const rawPassword = credentials && typeof credentials === 'object' ? credentials.password : undefined
  const username = typeof rawUsername === 'string' ? rawUsername.trim() : ''
  const password = typeof rawPassword === 'string' ? rawPassword : ''

  if (!username || !password) {
    throw new Error('Username and password are required.')
  }

  const res = await fetchWithTimeout(
    `${BASE_URL}/aiops/auth/login`,
    buildRequestOptions(options, {
      method: 'POST',
      skipAuth: true,
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ username, password }),
    })
  )
  return readJsonOrThrow(res)
}

export async function fetchCurrentUser(options = {}) {
  const res = await fetchWithTimeout(`${BASE_URL}/aiops/auth/me`, buildRequestOptions(options))
  return readJsonOrThrow(res)
}

export async function logoutUser(options = {}) {
  const res = await fetchWithTimeout(
    `${BASE_URL}/aiops/auth/logout`,
    buildRequestOptions(options, {
      method: 'POST',
    })
  )
  return readJsonOrThrow(res)
}

export async function fetchDatabaseHealth(options = {}) {
  const res = await fetchWithTimeout(`${BASE_URL}/health/database`, buildRequestOptions(options))
  return readJsonOrThrow(res)
}

export async function fetchAiopsStatus(options = {}) {
  const res = await fetchWithTimeout(`${BASE_URL}/aiops/status`, buildRequestOptions(options))
  return readJsonOrThrow(res)
}

export async function fetchIncidents(limitOrParams = 100, options = {}) {
  let params
  if (typeof limitOrParams === 'number') {
    params = Number.isFinite(limitOrParams) ? { limit: limitOrParams } : {}
  } else if (limitOrParams && typeof limitOrParams === 'object' && !Array.isArray(limitOrParams)) {
    params = limitOrParams
  } else {
    params = {}
  }

  const searchParams = buildSearchParams(params, INCIDENT_QUERY_KEYS)
  const query = searchParams.toString()
  const url = query ? `${BASE_URL}/aiops/incidents?${query}` : `${BASE_URL}/aiops/incidents`

  const res = await fetchWithTimeout(url, buildRequestOptions(options))
  return readJsonOrThrow(res)
}

export async function fetchIncidentDetail(incidentId, options = {}) {
  const cleanedId = normalizeIncidentId(incidentId)
  const encodedId = encodeURIComponent(cleanedId)
  const url = `${BASE_URL}/aiops/incidents/${encodedId}`

  const res = await fetchWithTimeout(url, buildRequestOptions(options))
  return readJsonOrThrow(res)
}

export async function updateIncidentStatus(incidentId, payload = {}, options = {}) {
  const cleanedId = normalizeIncidentId(incidentId)
  const encodedId = encodeURIComponent(cleanedId)

  const rawStatus = payload && typeof payload === 'object' ? payload.status : undefined
  const cleanedStatus = typeof rawStatus === 'string'
    ? rawStatus.trim()
    : String(rawStatus ?? '').trim()

  if (!cleanedStatus) {
    throw new Error('status is required')
  }

  const requestBody = {
    status: cleanedStatus,
  }

  if (
    payload &&
    typeof payload === 'object' &&
    payload.description !== undefined &&
    payload.description !== null
  ) {
    if (typeof payload.description !== 'string') {
      throw new Error('description must be a string')
    }
    const cleanedDescription = payload.description.trim()
    if (cleanedDescription) {
      if (cleanedDescription.length > MAX_INCIDENT_DESCRIPTION_LENGTH) {
        throw new Error(
          `description must not exceed ${MAX_INCIDENT_DESCRIPTION_LENGTH} characters`
        )
      }
      requestBody.description = cleanedDescription
    }
  }

  const url = `${BASE_URL}/aiops/incidents/${encodedId}/status`
  const res = await fetchWithTimeout(
    url,
    buildRequestOptions(options, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(requestBody),
    })
  )
  return readJsonOrThrow(res)
}

export async function fetchLogs(params = {}, options = {}) {
  const searchParams = buildSearchParams(params, LOG_QUERY_KEYS)
  const query = searchParams.toString()
  const url = query ? `${BASE_URL}/aiops/logs?${query}` : `${BASE_URL}/aiops/logs`

  const res = await fetchWithTimeout(url, buildRequestOptions(options))
  return readJsonOrThrow(res)
}

export async function fetchIncidentLogs(incidentId, params = {}, options = {}) {
  const cleanedId = normalizeIncidentId(incidentId)
  const encodedId = encodeURIComponent(cleanedId)
  const searchParams = buildSearchParams(params, INCIDENT_LOG_QUERY_KEYS)
  const query = searchParams.toString()
  const basePath = `${BASE_URL}/aiops/incidents/${encodedId}/logs`
  const url = query ? `${basePath}?${query}` : basePath

  const res = await fetchWithTimeout(url, buildRequestOptions(options))
  return readJsonOrThrow(res)
}
