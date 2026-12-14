// API base URL — in development Vite proxies /health and /aiops to FastAPI
// In production build, set VITE_API_BASE_URL env variable
const BASE_URL = import.meta.env.VITE_API_BASE_URL || ''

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
  const { signal: externalSignal, timeoutMs = DEFAULT_TIMEOUT_MS, ...fetchOptions } = options

  if (externalSignal?.aborted) {
    throw externalSignal.reason instanceof Error
      ? externalSignal.reason
      : createAbortError()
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
    return await fetch(url, { ...fetchOptions, signal: controller.signal })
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
  return reqOptions
}

async function readJsonOrThrow(res) {
  if (!res.ok) {
    const message = await parseApiError(res, `HTTP ${res.status}`)
    const err = new Error(message)
    err.status = res.status
    throw err
  }
  return res.json()
}

export async function fetchHealth() {
  const res = await fetchWithTimeout(`${BASE_URL}/health`)
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

export async function fetchDatabaseHealth() {
  const res = await fetchWithTimeout(`${BASE_URL}/health/database`)
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

export async function fetchAiopsStatus() {
  const res = await fetchWithTimeout(`${BASE_URL}/aiops/status`)
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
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

  const res = await fetchWithTimeout(url, { signal: options?.signal })
  if (!res.ok) {
    const message = await parseApiError(res, `HTTP ${res.status}`)
    const err = new Error(message)
    err.status = res.status
    throw err
  }
  return res.json()
}

export async function fetchIncidentLogs(incidentId, params = {}, options = {}) {
  const cleanedId = typeof incidentId === 'string'
    ? incidentId.trim()
    : String(incidentId ?? '').trim()

  if (!cleanedId) {
    throw new Error('incidentId is required')
  }

  const encodedId = encodeURIComponent(cleanedId)
  const searchParams = buildSearchParams(params, INCIDENT_LOG_QUERY_KEYS)
  const query = searchParams.toString()
  const basePath = `${BASE_URL}/aiops/incidents/${encodedId}/logs`
  const url = query ? `${basePath}?${query}` : basePath

  const res = await fetchWithTimeout(url, { signal: options?.signal })
  if (!res.ok) {
    const message = await parseApiError(res, `HTTP ${res.status}`)
    const err = new Error(message)
    err.status = res.status
    throw err
  }
  return res.json()
}
