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
  'severities',
  'service',
  'endpoint',
  'request_id',
  'status_code',
  'status_class',
  'error_type',
  'source',
  'method',
  'min_response_time_ms',
  'start_time',
  'end_time',
  'sort_by',
  'sort_order',
  'limit',
  'offset',
]

const LOG_SUMMARY_QUERY_KEYS = [
  'service',
  'severity',
  'severities',
  'start_time',
  'end_time',
  'service_limit',
]

const INCIDENT_QUERY_KEYS = [
  'limit',
  'offset',
  'status',
  'severity',
  'start_time',
  'end_time',
  'q',
  'sort_by',
  'include_priority',
]

const INCIDENT_SUMMARY_QUERY_KEYS = [
  'status',
  'severity',
  'start_time',
  'end_time',
  'q',
]

const INCIDENT_ANALYTICS_QUERY_KEYS = [
  'status',
  'severity',
  'path',
  'start_time',
  'end_time',
  'q',
  'granularity',
  'endpoint_limit',
]

const INCIDENT_PATTERNS_QUERY_KEYS = [
  'window_days',
  'limit',
  'min_occurrences',
  'status',
  'severity',
  'path',
  'start_time',
  'end_time',
  'q',
]

const INCIDENT_LOG_QUERY_KEYS = [
  'correlation_type',
  'refresh',
  'window_seconds',
  'limit',
  'offset',
]

const INCIDENT_INVESTIGATION_QUERY_KEYS = [
  'window_minutes',
  'related_limit',
  'timeline_limit',
]

const ADMIN_USER_QUERY_KEYS = [
  'include_inactive',
  'role',
  'limit',
  'offset',
]

const ADMIN_API_KEY_QUERY_KEYS = [
  'include_inactive',
  'limit',
  'offset',
]

const ADMIN_AUDIT_QUERY_KEYS = [
  'limit',
  'offset',
  'action',
  'target_type',
  'target_id',
  'actor_id',
]

const MAX_INCIDENT_QUERY_LIMIT = 100
const MAX_INCIDENT_QUERY_OFFSET = 10000
const VALID_INCIDENT_SORT_BY = Object.freeze(['timestamp_utc', 'priority'])
const MAX_INCIDENT_PATH_LENGTH = 255
const MAX_ANALYTICS_ENDPOINT_LIMIT = 50
const VALID_ANALYTICS_GRANULARITIES = Object.freeze(['auto', 'hour', 'day'])
const MAX_PATTERN_WINDOW_DAYS = 90
const MAX_PATTERN_LIMIT = 50
const MAX_MIN_PATTERN_OCCURRENCES = 20
const MAX_INVESTIGATION_WINDOW_MINUTES = 1440
const MAX_INVESTIGATION_RELATED_LIMIT = 20
const MAX_INVESTIGATION_TIMELINE_LIMIT = 100
const INCIDENT_ID_PATTERN = /^[A-Za-z0-9_-]{3,64}$/
const MAX_TRIAGE_SUMMARY_LENGTH = 2000
const MAX_RESPONSE_ACTION_LENGTH = 2000
const MAX_OPERATOR_NOTE_LENGTH = 500
const MAX_INCIDENT_DESCRIPTION_LENGTH = 500
const MAX_ADMIN_LIST_LIMIT = 500
const MAX_ADMIN_LIST_OFFSET = 10000
const MIN_ADMIN_PASSWORD_LENGTH = 12
const MAX_ADMIN_PASSWORD_LENGTH = 128
const MAX_DISPLAY_NAME_LENGTH = 128
const MAX_API_KEY_NAME_LENGTH = 64
const ADMIN_USER_ROLES = Object.freeze(['ADMIN', 'ANALYST', 'VIEWER'])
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

    if (Array.isArray(value)) {
      if (key !== 'severities') continue
      const seen = new Set()
      for (const item of value) {
        if (typeof item !== 'string') continue
        const trimmed = item.trim()
        if (!trimmed) continue
        const dedupKey = trimmed.toUpperCase()
        if (seen.has(dedupKey)) continue
        seen.add(dedupKey)
        searchParams.append(key, trimmed)
      }
    } else if (typeof value === 'string') {
      const trimmed = value.trim()
      if (trimmed !== '') {
        searchParams.set(key, trimmed)
      }
    } else if (typeof value === 'number') {
      if (Number.isFinite(value)) {
        searchParams.set(key, String(value))
      }
    } else if (
      typeof value === 'boolean' &&
      (key === 'refresh' || key === 'include_inactive' || key === 'include_priority')
    ) {
      searchParams.set(key, String(value))
    }
  }

  return searchParams
}

function normalizeRequiredId(value, label) {
  const cleanedId = typeof value === 'string'
    ? value.trim()
    : String(value ?? '').trim()

  if (!cleanedId) {
    throw new Error(`${label} is required`)
  }
  return cleanedId
}

function normalizeIncidentId(incidentId) {
  return normalizeRequiredId(incidentId, 'incidentId')
}

function normalizeAdminPaginationParams(params = {}) {
  if (!params || typeof params !== 'object' || Array.isArray(params)) {
    return {}
  }
  const normalized = { ...params }
  if (normalized.limit !== undefined && normalized.limit !== null) {
    if (
      typeof normalized.limit !== 'number' ||
      !Number.isInteger(normalized.limit) ||
      normalized.limit < 1 ||
      normalized.limit > MAX_ADMIN_LIST_LIMIT
    ) {
      throw new Error(`limit must be an integer between 1 and ${MAX_ADMIN_LIST_LIMIT}`)
    }
  }
  if (normalized.offset !== undefined && normalized.offset !== null) {
    if (
      typeof normalized.offset !== 'number' ||
      !Number.isInteger(normalized.offset) ||
      normalized.offset < 0 ||
      normalized.offset > MAX_ADMIN_LIST_OFFSET
    ) {
      throw new Error(`offset must be an integer between 0 and ${MAX_ADMIN_LIST_OFFSET}`)
    }
  }
  if (
    normalized.include_inactive !== undefined &&
    normalized.include_inactive !== null &&
    typeof normalized.include_inactive !== 'boolean'
  ) {
    throw new Error('include_inactive must be a boolean')
  }
  return normalized
}

function validateAdminPassword(password, label = 'Password') {
  if (typeof password !== 'string' || !password || !password.trim()) {
    throw new Error(`${label} must not be empty.`)
  }
  if (password.includes('\0')) {
    throw new Error(`${label} contains invalid characters.`)
  }
  if (password.length < MIN_ADMIN_PASSWORD_LENGTH) {
    throw new Error(
      `${label} must contain at least ${MIN_ADMIN_PASSWORD_LENGTH} characters.`
    )
  }
  if (password.length > MAX_ADMIN_PASSWORD_LENGTH) {
    throw new Error(
      `${label} must not exceed ${MAX_ADMIN_PASSWORD_LENGTH} characters.`
    )
  }
  return password
}

function validateDisplayName(displayName) {
  if (typeof displayName !== 'string' || !displayName.trim()) {
    throw new Error('Display name must not be empty.')
  }
  const cleaned = displayName.trim()
  if (cleaned.length > MAX_DISPLAY_NAME_LENGTH) {
    throw new Error(`Display name must not exceed ${MAX_DISPLAY_NAME_LENGTH} characters.`)
  }
  return cleaned
}

function validateAdminUserRole(role) {
  if (typeof role !== 'string' || !role.trim()) {
    throw new Error('Role is required.')
  }
  const cleaned = role.trim().toUpperCase()
  if (!ADMIN_USER_ROLES.includes(cleaned)) {
    throw new Error('Role must be ADMIN, ANALYST, or VIEWER.')
  }
  return cleaned
}

async function sendJsonRequest(url, method, bodyObj, options = {}) {
  const extraFetchOptions = { method }
  if (bodyObj !== undefined) {
    extraFetchOptions.headers = {
      'Content-Type': 'application/json',
    }
    extraFetchOptions.body = JSON.stringify(bodyObj)
  }
  const res = await fetchWithTimeout(url, buildRequestOptions(options, extraFetchOptions))
  return readJsonOrThrow(res)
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

export async function fetchPipelineStatus(options = {}) {
  const res = await fetchWithTimeout(
    `${BASE_URL}/aiops/pipeline/status`,
    buildRequestOptions(options)
  )
  return readJsonOrThrow(res)
}

function normalizeIncidentPaginationParams(params = {}) {
  if (!params || typeof params !== 'object' || Array.isArray(params)) {
    return {}
  }
  const normalized = { ...params }
  if (normalized.limit !== undefined && normalized.limit !== null) {
    if (
      typeof normalized.limit !== 'number' ||
      !Number.isInteger(normalized.limit) ||
      normalized.limit < 1 ||
      normalized.limit > MAX_INCIDENT_QUERY_LIMIT
    ) {
      throw new Error(`limit must be an integer between 1 and ${MAX_INCIDENT_QUERY_LIMIT}`)
    }
  }
  if (normalized.offset !== undefined && normalized.offset !== null) {
    if (
      typeof normalized.offset !== 'number' ||
      !Number.isInteger(normalized.offset) ||
      normalized.offset < 0 ||
      normalized.offset > MAX_INCIDENT_QUERY_OFFSET
    ) {
      throw new Error(`offset must be an integer between 0 and ${MAX_INCIDENT_QUERY_OFFSET}`)
    }
  }
  if (normalized.sort_by !== undefined && normalized.sort_by !== null) {
    if (typeof normalized.sort_by !== 'string') {
      throw new Error(`sort_by must be one of: ${VALID_INCIDENT_SORT_BY.join(', ')}.`)
    }
    if (normalized.sort_by.includes('\0')) {
      throw new Error('sort_by must not contain NUL bytes.')
    }
    const cleanedSortBy = normalized.sort_by.trim().toLowerCase()
    if (!VALID_INCIDENT_SORT_BY.includes(cleanedSortBy)) {
      throw new Error(`sort_by must be one of: ${VALID_INCIDENT_SORT_BY.join(', ')}.`)
    }
    normalized.sort_by = cleanedSortBy
  }
  if (normalized.include_priority !== undefined && normalized.include_priority !== null) {
    if (typeof normalized.include_priority !== 'boolean') {
      throw new Error('include_priority must be a boolean.')
    }
  }
  return normalized
}

export async function fetchIncidents(limitOrParams = 100, options = {}) {
  let rawParams
  if (typeof limitOrParams === 'number') {
    rawParams = Number.isFinite(limitOrParams) ? { limit: limitOrParams } : {}
  } else if (limitOrParams && typeof limitOrParams === 'object' && !Array.isArray(limitOrParams)) {
    rawParams = limitOrParams
  } else {
    rawParams = {}
  }

  const params = normalizeIncidentPaginationParams(rawParams)
  const searchParams = buildSearchParams(params, INCIDENT_QUERY_KEYS)
  const query = searchParams.toString()
  const url = query ? `${BASE_URL}/aiops/incidents?${query}` : `${BASE_URL}/aiops/incidents`

  const res = await fetchWithTimeout(url, buildRequestOptions(options))
  return readJsonOrThrow(res)
}

export async function fetchIncidentSummary(params = {}, options = {}) {
  const safeParams =
    params && typeof params === 'object' && !Array.isArray(params) ? params : {}
  const searchParams = buildSearchParams(safeParams, INCIDENT_SUMMARY_QUERY_KEYS)
  const query = searchParams.toString()
  const url = query
    ? `${BASE_URL}/aiops/incidents/summary?${query}`
    : `${BASE_URL}/aiops/incidents/summary`

  const res = await fetchWithTimeout(url, buildRequestOptions(options))
  return readJsonOrThrow(res)
}

function validateOptionalBoundedInt(value, { name, min, max }) {
  if (value === undefined || value === null) return undefined
  if (
    typeof value !== 'number' ||
    !Number.isInteger(value) ||
    value < min ||
    value > max
  ) {
    throw new Error(`${name} must be an integer between ${min} and ${max}.`)
  }
  return value
}

function validateOptionalIncidentPath(value) {
  if (value === undefined || value === null) return undefined
  if (typeof value !== 'string') {
    throw new Error('path must be a string.')
  }
  if (value.includes('\0')) {
    throw new Error('path must not contain NUL bytes.')
  }
  const cleanedPath = value.trim()
  if (cleanedPath.length > MAX_INCIDENT_PATH_LENGTH) {
    throw new Error(
      `path must not exceed ${MAX_INCIDENT_PATH_LENGTH} characters.`
    )
  }
  return cleanedPath
}

function normalizeIncidentAnalyticsParams(params = {}) {
  if (!params || typeof params !== 'object' || Array.isArray(params)) {
    throw new Error('Incident analytics params must be an object.')
  }

  const normalized = { ...params }

  validateOptionalBoundedInt(normalized.endpoint_limit, {
    name: 'endpoint_limit',
    min: 1,
    max: MAX_ANALYTICS_ENDPOINT_LIMIT,
  })

  if (normalized.granularity !== undefined && normalized.granularity !== null) {
    if (typeof normalized.granularity !== 'string') {
      throw new Error('granularity must be a string.')
    }
    if (normalized.granularity.includes('\0')) {
      throw new Error('granularity must not contain NUL bytes.')
    }
    const cleanedGranularity = normalized.granularity.trim().toLowerCase()
    if (!cleanedGranularity) {
      delete normalized.granularity
    } else if (!VALID_ANALYTICS_GRANULARITIES.includes(cleanedGranularity)) {
      throw new Error(
        `granularity must be one of: ${VALID_ANALYTICS_GRANULARITIES.join(', ')}.`
      )
    } else {
      normalized.granularity = cleanedGranularity
    }
  }

  if (normalized.path !== undefined && normalized.path !== null) {
    normalized.path = validateOptionalIncidentPath(normalized.path)
  }

  return normalized
}

function normalizeIncidentPatternsParams(params = {}) {
  if (!params || typeof params !== 'object' || Array.isArray(params)) {
    throw new Error('Incident pattern params must be an object.')
  }

  const normalized = { ...params }

  validateOptionalBoundedInt(normalized.window_days, {
    name: 'window_days',
    min: 1,
    max: MAX_PATTERN_WINDOW_DAYS,
  })
  validateOptionalBoundedInt(normalized.limit, {
    name: 'limit',
    min: 1,
    max: MAX_PATTERN_LIMIT,
  })
  validateOptionalBoundedInt(normalized.min_occurrences, {
    name: 'min_occurrences',
    min: 1,
    max: MAX_MIN_PATTERN_OCCURRENCES,
  })

  if (normalized.path !== undefined && normalized.path !== null) {
    normalized.path = validateOptionalIncidentPath(normalized.path)
  }

  for (const field of ['status', 'severity', 'start_time', 'end_time', 'q']) {
    const val = normalized[field]
    if (val === undefined || val === null) continue
    if (typeof val !== 'string') {
      throw new Error(`${field} must be a string.`)
    }
    if (val.includes('\0')) {
      throw new Error(`${field} must not contain NUL bytes.`)
    }
  }

  return normalized
}

export async function fetchIncidentAnalytics(params = {}, options = {}) {
  const normalized = normalizeIncidentAnalyticsParams(params)
  const searchParams = buildSearchParams(normalized, INCIDENT_ANALYTICS_QUERY_KEYS)
  const query = searchParams.toString()
  const url = query
    ? `${BASE_URL}/aiops/incidents/analytics?${query}`
    : `${BASE_URL}/aiops/incidents/analytics`

  const res = await fetchWithTimeout(url, buildRequestOptions(options))
  return readJsonOrThrow(res)
}

export async function fetchIncidentPatterns(params = {}, options = {}) {
  const normalized = normalizeIncidentPatternsParams(params)
  const searchParams = buildSearchParams(normalized, INCIDENT_PATTERNS_QUERY_KEYS)
  const query = searchParams.toString()
  const url = query
    ? `${BASE_URL}/aiops/incidents/patterns?${query}`
    : `${BASE_URL}/aiops/incidents/patterns`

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

function normalizeIncidentInvestigationParams(params = {}) {
  if (!params || typeof params !== 'object' || Array.isArray(params)) {
    throw new Error('Incident investigation params must be an object.')
  }

  const normalized = { ...params }

  validateOptionalBoundedInt(normalized.window_minutes, {
    name: 'window_minutes',
    min: 1,
    max: MAX_INVESTIGATION_WINDOW_MINUTES,
  })
  validateOptionalBoundedInt(normalized.related_limit, {
    name: 'related_limit',
    min: 1,
    max: MAX_INVESTIGATION_RELATED_LIMIT,
  })
  validateOptionalBoundedInt(normalized.timeline_limit, {
    name: 'timeline_limit',
    min: 1,
    max: MAX_INVESTIGATION_TIMELINE_LIMIT,
  })

  return normalized
}

export async function fetchIncidentInvestigation(incidentId, params = {}, options = {}) {
  const cleanedId = normalizeIncidentId(incidentId)
  if (typeof incidentId !== 'string') {
    throw new Error('incidentId must be a string.')
  }
  if (cleanedId.includes('\0') || !INCIDENT_ID_PATTERN.test(cleanedId)) {
    throw new Error(
      "Invalid incidentId format. Expected 3-64 alphanumeric, '-' or '_' characters."
    )
  }

  const encodedId = encodeURIComponent(cleanedId)
  const normalized = normalizeIncidentInvestigationParams(params)
  const searchParams = buildSearchParams(normalized, INCIDENT_INVESTIGATION_QUERY_KEYS)
  const query = searchParams.toString()
  const basePath = `${BASE_URL}/aiops/incidents/${encodedId}/investigation`
  const url = query ? `${basePath}?${query}` : basePath

  const res = await fetchWithTimeout(url, buildRequestOptions(options))
  return readJsonOrThrow(res)
}

export async function updateIncidentTriage(incidentId, payload = {}, options = {}) {
  const cleanedId = normalizeIncidentId(incidentId)
  const encodedId = encodeURIComponent(cleanedId)

  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('Triage update payload must be an object.')
  }

  const hasRca =
    Object.prototype.hasOwnProperty.call(payload, 'rca_summary') &&
    payload.rca_summary !== undefined
  const hasAction =
    Object.prototype.hasOwnProperty.call(payload, 'response_action') &&
    payload.response_action !== undefined

  if (!hasRca && !hasAction) {
    throw new Error("At least one of 'rca_summary' or 'response_action' must be provided.")
  }

  const requestBody = {}

  if (hasRca) {
    if (payload.rca_summary === null) {
      requestBody.rca_summary = null
    } else if (typeof payload.rca_summary !== 'string') {
      throw new Error('rca_summary must be a string or null.')
    } else {
      if (payload.rca_summary.includes('\0')) {
        throw new Error('rca_summary must not contain NUL bytes.')
      }
      const trimmed = payload.rca_summary.trim()
      if (trimmed.length > MAX_TRIAGE_SUMMARY_LENGTH) {
        throw new Error(`rca_summary must not exceed ${MAX_TRIAGE_SUMMARY_LENGTH} characters.`)
      }
      requestBody.rca_summary = trimmed
    }
  }

  if (hasAction) {
    if (payload.response_action === null) {
      requestBody.response_action = null
    } else if (typeof payload.response_action !== 'string') {
      throw new Error('response_action must be a string or null.')
    } else {
      if (payload.response_action.includes('\0')) {
        throw new Error('response_action must not contain NUL bytes.')
      }
      const trimmed = payload.response_action.trim()
      if (trimmed.length > MAX_RESPONSE_ACTION_LENGTH) {
        throw new Error(
          `response_action must not exceed ${MAX_RESPONSE_ACTION_LENGTH} characters.`
        )
      }
      requestBody.response_action = trimmed
    }
  }

  if (
    Object.prototype.hasOwnProperty.call(payload, 'operator_note') &&
    payload.operator_note !== undefined &&
    payload.operator_note !== null
  ) {
    if (typeof payload.operator_note !== 'string') {
      throw new Error('operator_note must be a string or null.')
    }
    if (payload.operator_note.includes('\0')) {
      throw new Error('operator_note must not contain NUL bytes.')
    }
    const trimmedNote = payload.operator_note.trim()
    if (trimmedNote) {
      if (trimmedNote.length > MAX_OPERATOR_NOTE_LENGTH) {
        throw new Error(
          `operator_note must not exceed ${MAX_OPERATOR_NOTE_LENGTH} characters.`
        )
      }
      requestBody.operator_note = trimmedNote
    }
  }

  const url = `${BASE_URL}/aiops/incidents/${encodedId}/triage`
  return sendJsonRequest(url, 'PATCH', requestBody, options)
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

export async function fetchLogSummary(params = {}, options = {}) {
  const searchParams = buildSearchParams(params, LOG_SUMMARY_QUERY_KEYS)
  const query = searchParams.toString()
  const url = query
    ? `${BASE_URL}/aiops/logs/summary?${query}`
    : `${BASE_URL}/aiops/logs/summary`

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

export async function changeOwnPassword(payload = {}, options = {}) {
  const rawCurrent =
    payload && typeof payload === 'object' ? payload.current_password : undefined
  const rawNew =
    payload && typeof payload === 'object' ? payload.new_password : undefined

  if (typeof rawCurrent !== 'string' || !rawCurrent) {
    throw new Error('Current password is required.')
  }
  const newPassword = validateAdminPassword(rawNew, 'New password')

  return sendJsonRequest(
    `${BASE_URL}/aiops/auth/password`,
    'POST',
    {
      current_password: rawCurrent,
      new_password: newPassword,
    },
    options
  )
}

export async function fetchAdminUsers(params = {}, options = {}) {
  const normalized = normalizeAdminPaginationParams(params)
  const searchParams = buildSearchParams(normalized, ADMIN_USER_QUERY_KEYS)
  const query = searchParams.toString()
  const url = query ? `${BASE_URL}/aiops/admin/users?${query}` : `${BASE_URL}/aiops/admin/users`

  const res = await fetchWithTimeout(url, buildRequestOptions(options))
  return readJsonOrThrow(res)
}

export async function fetchAdminUserDetail(userId, options = {}) {
  const cleanedId = normalizeRequiredId(userId, 'userId')
  const url = `${BASE_URL}/aiops/admin/users/${encodeURIComponent(cleanedId)}`

  const res = await fetchWithTimeout(url, buildRequestOptions(options))
  return readJsonOrThrow(res)
}

export async function createAdminUser(payload = {}, options = {}) {
  const body = payload && typeof payload === 'object' ? payload : {}
  const username = typeof body.username === 'string' ? body.username.trim() : ''
  if (!username) {
    throw new Error('Username is required.')
  }
  const displayName = validateDisplayName(body.display_name)
  const password = validateAdminPassword(body.password, 'Password')
  const role = validateAdminUserRole(body.role)

  let isActive = true
  if (body.is_active !== undefined) {
    if (typeof body.is_active !== 'boolean') {
      throw new Error('is_active must be a boolean.')
    }
    isActive = body.is_active
  }

  return sendJsonRequest(
    `${BASE_URL}/aiops/admin/users`,
    'POST',
    {
      username,
      display_name: displayName,
      password,
      role,
      is_active: isActive,
    },
    options
  )
}

export async function updateAdminUserProfile(userId, payload = {}, options = {}) {
  const cleanedId = normalizeRequiredId(userId, 'userId')
  const body = payload && typeof payload === 'object' ? payload : {}
  const displayName = validateDisplayName(body.display_name)

  return sendJsonRequest(
    `${BASE_URL}/aiops/admin/users/${encodeURIComponent(cleanedId)}`,
    'PATCH',
    { display_name: displayName },
    options
  )
}

export async function updateAdminUserRole(userId, roleOrPayload, options = {}) {
  const cleanedId = normalizeRequiredId(userId, 'userId')
  const rawRole =
    roleOrPayload && typeof roleOrPayload === 'object' && !Array.isArray(roleOrPayload)
      ? roleOrPayload.role
      : roleOrPayload
  const role = validateAdminUserRole(rawRole)

  return sendJsonRequest(
    `${BASE_URL}/aiops/admin/users/${encodeURIComponent(cleanedId)}/role`,
    'PATCH',
    { role },
    options
  )
}

export async function updateAdminUserStatus(userId, statusOrPayload, options = {}) {
  const cleanedId = normalizeRequiredId(userId, 'userId')
  const rawActive =
    statusOrPayload && typeof statusOrPayload === 'object' && !Array.isArray(statusOrPayload)
      ? statusOrPayload.is_active
      : statusOrPayload

  if (typeof rawActive !== 'boolean') {
    throw new Error('is_active must be a boolean.')
  }

  return sendJsonRequest(
    `${BASE_URL}/aiops/admin/users/${encodeURIComponent(cleanedId)}/status`,
    'PATCH',
    { is_active: rawActive },
    options
  )
}

export async function resetAdminUserPassword(userId, passwordOrPayload, options = {}) {
  const cleanedId = normalizeRequiredId(userId, 'userId')
  const rawNewPassword =
    passwordOrPayload && typeof passwordOrPayload === 'object' && !Array.isArray(passwordOrPayload)
      ? passwordOrPayload.new_password
      : passwordOrPayload
  const newPassword = validateAdminPassword(rawNewPassword, 'New password')

  return sendJsonRequest(
    `${BASE_URL}/aiops/admin/users/${encodeURIComponent(cleanedId)}/password-reset`,
    'POST',
    { new_password: newPassword },
    options
  )
}

export async function fetchAdminApiKeys(params = {}, options = {}) {
  const normalized = normalizeAdminPaginationParams(params)
  const searchParams = buildSearchParams(normalized, ADMIN_API_KEY_QUERY_KEYS)
  const query = searchParams.toString()
  const url = query
    ? `${BASE_URL}/aiops/admin/api-keys?${query}`
    : `${BASE_URL}/aiops/admin/api-keys`

  const res = await fetchWithTimeout(url, buildRequestOptions(options))
  return readJsonOrThrow(res)
}

export async function createAdminApiKey(payload = {}, options = {}) {
  const body = payload && typeof payload === 'object' ? payload : {}
  const name = typeof body.name === 'string' ? body.name.trim() : ''
  if (!name) {
    throw new Error('API key name must not be empty.')
  }
  if (name.length > MAX_API_KEY_NAME_LENGTH) {
    throw new Error(`API key name must not exceed ${MAX_API_KEY_NAME_LENGTH} characters.`)
  }

  let expiresAt = null
  if (body.expires_at !== undefined && body.expires_at !== null && body.expires_at !== '') {
    let parsedDate = null
    if (body.expires_at instanceof Date) {
      parsedDate = body.expires_at
    } else if (typeof body.expires_at === 'string') {
      const trimmedDate = body.expires_at.trim()
      if (trimmedDate) {
        parsedDate = new Date(trimmedDate)
      }
    } else {
      throw new Error('expires_at must be a valid ISO timestamp or null.')
    }

    if (parsedDate) {
      if (Number.isNaN(parsedDate.getTime())) {
        throw new Error('expires_at must be a valid date and time.')
      }
      if (parsedDate.getTime() <= Date.now()) {
        throw new Error('API key expiration timestamp must be in the future.')
      }
      expiresAt = parsedDate.toISOString()
    }
  }

  return sendJsonRequest(
    `${BASE_URL}/aiops/admin/api-keys`,
    'POST',
    {
      name,
      expires_at: expiresAt,
    },
    options
  )
}

export async function revokeAdminApiKey(keyId, options = {}) {
  const cleanedId = normalizeRequiredId(keyId, 'keyId')
  return sendJsonRequest(
    `${BASE_URL}/aiops/admin/api-keys/${encodeURIComponent(cleanedId)}/revoke`,
    'POST',
    undefined,
    options
  )
}

export async function fetchAdminAuditEvents(params = {}, options = {}) {
  const normalized = normalizeAdminPaginationParams(params)
  const searchParams = buildSearchParams(normalized, ADMIN_AUDIT_QUERY_KEYS)
  const query = searchParams.toString()
  const url = query
    ? `${BASE_URL}/aiops/admin/audit-events?${query}`
    : `${BASE_URL}/aiops/admin/audit-events`

  const res = await fetchWithTimeout(url, buildRequestOptions(options))
  return readJsonOrThrow(res)
}
