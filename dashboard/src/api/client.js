// API base URL — in development Vite proxies /health and /aiops to FastAPI
// In production build, set VITE_API_BASE_URL env variable
const BASE_URL = import.meta.env.VITE_API_BASE_URL || ''

const DEFAULT_TIMEOUT_MS = 8000

async function fetchWithTimeout(url, options = {}) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), DEFAULT_TIMEOUT_MS)
  try {
    const response = await fetch(url, { ...options, signal: controller.signal })
    clearTimeout(timer)
    return response
  } catch (err) {
    clearTimeout(timer)
    throw err
  }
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

export async function fetchIncidents(limit = 100) {
  const res = await fetchWithTimeout(`${BASE_URL}/aiops/incidents?limit=${limit}`)
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}
