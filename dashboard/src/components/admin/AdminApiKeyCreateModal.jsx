import { useCallback, useEffect, useRef, useState } from 'react'
import { createAdminApiKey } from '../../api/client'
import {
  ADMIN_FIELD_ERROR_STYLE,
  ADMIN_FIELD_LABEL_STYLE,
  ADMIN_INPUT_STYLE,
  formatAdminApiError,
  formatUtcTimestamp,
  getFocusableElements,
} from './adminUiUtils'

const MAX_API_KEY_NAME_LENGTH = 64

export default function AdminApiKeyCreateModal({
  isOpen,
  isAdmin,
  isActiveTab = true,
  onClose,
  onCreated,
}) {
  const [name, setName] = useState('')
  const [expiresAtInput, setExpiresAtInput] = useState('')
  const [fieldErrors, setFieldErrors] = useState({})
  const [submitError, setSubmitError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  // One-time provisioned result state (rawKey cleared on close/tab switch/unmount)
  const [provisionedMeta, setProvisionedMeta] = useState(null)
  const [rawApiKey, setRawApiKey] = useState('')
  const [copyStatus, setCopyStatus] = useState('') // '' | 'copied' | 'error'
  const [copyMessage, setCopyMessage] = useState('')

  const mountedRef = useRef(true)
  const submittingRef = useRef(false)
  const isActiveTabRef = useRef(isActiveTab)
  const onCloseRef = useRef(onClose)
  const abortControllerRef = useRef(null)
  const dialogRef = useRef(null)
  const nameInputRef = useRef(null)
  const previousFocusRef = useRef(null)

  isActiveTabRef.current = isActiveTab
  onCloseRef.current = onClose

  const clearProvisionedState = useCallback(() => {
    setProvisionedMeta(null)
    setRawApiKey('')
    setCopyStatus('')
    setCopyMessage('')
  }, [])

  const resetAllState = useCallback(() => {
    setName('')
    setExpiresAtInput('')
    setFieldErrors({})
    setSubmitError('')
    clearProvisionedState()
  }, [clearProvisionedState])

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

  // Immediately clear one-time secret state if modal closes, auth drops, or user leaves API Keys tab
  useEffect(() => {
    if (!isOpen || !isAdmin || !isActiveTab) {
      resetAllState()
      if (isOpen && !isActiveTab && !submittingRef.current && typeof onCloseRef.current === 'function') {
        onCloseRef.current()
      }
      return undefined
    }

    previousFocusRef.current =
      document.activeElement instanceof HTMLElement ? document.activeElement : null

    const focusTimer = setTimeout(() => {
      if (mountedRef.current) {
        nameInputRef.current?.focus()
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
  }, [isActiveTab, isAdmin, isOpen, resetAllState])

  const handleClose = useCallback(() => {
    if (submittingRef.current) return
    resetAllState()
    if (typeof onCloseRef.current === 'function') {
      onCloseRef.current()
    }
  }, [resetAllState])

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

  const handleCopyKey = async () => {
    if (!rawApiKey) return
    setCopyStatus('')
    setCopyMessage('')

    if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
      setCopyStatus('error')
      setCopyMessage(
        'Clipboard API is unavailable in this browser context. Select and copy the key manually before closing.'
      )
      return
    }

    try {
      await navigator.clipboard.writeText(rawApiKey)
      if (!mountedRef.current) return
      setCopyStatus('copied')
      setCopyMessage('API key copied to clipboard.')
    } catch {
      if (!mountedRef.current) return
      setCopyStatus('error')
      setCopyMessage(
        'Unable to copy automatically due to clipboard permissions. Please copy the key manually before closing.'
      )
    }
  }

  const handleSubmit = async (e) => {
    e.preventDefault()
    if (submittingRef.current || !isAdmin || provisionedMeta) return

    const cleanName = name.trim()
    const rawExpires = expiresAtInput.trim()
    const nextErrors = {}

    if (!cleanName) {
      nextErrors.name = 'API key name is required.'
    } else if (cleanName.length > MAX_API_KEY_NAME_LENGTH) {
      nextErrors.name = `API key name must not exceed ${MAX_API_KEY_NAME_LENGTH} characters.`
    }

    let expiresAtIso = null
    if (rawExpires) {
      const parsed = new Date(rawExpires)
      if (Number.isNaN(parsed.getTime())) {
        nextErrors.expiresAt = 'Please enter a valid expiration date and time.'
      } else if (parsed.getTime() <= Date.now()) {
        nextErrors.expiresAt = 'API key expiration must be in the future.'
      } else {
        expiresAtIso = parsed.toISOString()
      }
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

    let res = null
    try {
      res = await createAdminApiKey(
        {
          name: cleanName,
          expires_at: expiresAtIso,
        },
        { signal: controller.signal }
      )
    } catch (err) {
      if (!mountedRef.current || err?.name === 'AbortError') {
        return
      }
      setSubmitError(formatAdminApiError(err, 'Unable to provision API key.'))
    } finally {
      if (abortControllerRef.current === controller) {
        abortControllerRef.current = null
      }
      submittingRef.current = false
      if (mountedRef.current) {
        setSubmitting(false)
      }
    }

    if (res && mountedRef.current) {
      if (typeof onCreated === 'function') {
        onCreated()
      }

      if (!isActiveTabRef.current) {
        resetAllState()
        if (typeof onCloseRef.current === 'function') {
          onCloseRef.current()
        }
        return
      }

      const keyObj = res.api_key && typeof res.api_key === 'object' ? res.api_key : null
      const secretOnce =
        typeof keyObj?.api_key === 'string' && keyObj.api_key.trim()
          ? keyObj.api_key.trim()
          : ''

      // Keep only non-secret metadata in provisionedMeta; hold rawApiKey separately for one-time view
      setProvisionedMeta(
        keyObj
          ? {
              key_id: keyObj.key_id,
              name: keyObj.name,
              key_prefix: keyObj.key_prefix,
              role: keyObj.role,
              expires_at: keyObj.expires_at,
              created_at: keyObj.created_at,
              message: res.message,
            }
          : { message: res.message || 'API key created.' }
      )
      setRawApiKey(secretOnce)
      setName('')
      setExpiresAtInput('')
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
        aria-labelledby="create-apikey-modal-title"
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
            <h2 id="create-apikey-modal-title" style={{ fontSize: '1.15rem', marginBottom: 4 }}>
              {provisionedMeta ? 'API Key Provisioned' : 'Create INGESTOR API Key'}
            </h2>
            <p className="text-muted" style={{ fontSize: '0.8rem', lineHeight: 1.45 }}>
              {provisionedMeta
                ? 'Store this credential securely. It cannot be retrieved after closing this dialog.'
                : 'Provision a scoped INGESTOR-only API key for automated log ingestion clients.'}
            </p>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={handleClose}
            disabled={submitting}
            aria-label="Close API key dialog"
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

        {provisionedMeta ? (
          <div>
            <div
              role="alert"
              style={{
                padding: 'var(--spacing-sm) var(--spacing-md)',
                background: 'rgba(245, 158, 11, 0.1)',
                border: '1px solid rgba(245, 158, 11, 0.35)',
                borderRadius: 'var(--radius-sm)',
                marginBottom: 'var(--spacing-md)',
                fontSize: '0.8rem',
                color: 'var(--color-warning)',
                lineHeight: 1.45,
              }}
            >
              <strong>Important:</strong> Copy and store this API key now. For security, the full
              key is shown <strong>only once</strong> and cannot be retrieved again later.
            </div>

            <div
              className="grid-2 mb-md"
              style={{
                background: 'var(--color-bg)',
                border: '1px solid var(--color-border-soft)',
                borderRadius: 'var(--radius-sm)',
                padding: 'var(--spacing-sm) var(--spacing-md)',
                fontSize: '0.78rem',
              }}
            >
              <div>
                <div className="text-dim">Key Name</div>
                <div style={{ fontWeight: 600 }}>{provisionedMeta.name || '—'}</div>
              </div>
              <div>
                <div className="text-dim">Key ID</div>
                <div className="text-mono">{provisionedMeta.key_id || '—'}</div>
              </div>
              <div>
                <div className="text-dim">Prefix</div>
                <div className="text-mono">{provisionedMeta.key_prefix || '—'}</div>
              </div>
              <div>
                <div className="text-dim">Expires (UTC)</div>
                <div className="text-mono">
                  {provisionedMeta.expires_at
                    ? formatUtcTimestamp(provisionedMeta.expires_at)
                    : 'Never'}
                </div>
              </div>
            </div>

            {rawApiKey ? (
              <div className="mb-md">
                <div style={ADMIN_FIELD_LABEL_STYLE}>One-Time Plaintext API Key</div>
                <div
                  style={{
                    background: 'var(--color-bg)',
                    border: '1px solid var(--color-border)',
                    borderRadius: 'var(--radius-sm)',
                    padding: '10px 12px',
                    marginBottom: 'var(--spacing-sm)',
                  }}
                >
                  <code
                    style={{
                      display: 'block',
                      wordBreak: 'break-all',
                      userSelect: 'all',
                      color: 'var(--color-text)',
                      fontSize: '0.82rem',
                    }}
                  >
                    {rawApiKey}
                  </code>
                </div>
                <div className="flex-center gap-sm" style={{ flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={handleCopyKey}
                  >
                    {copyStatus === 'copied' ? '✓ Copied' : 'Copy API Key'}
                  </button>
                  {copyMessage && (
                    <span
                      role="status"
                      aria-live="polite"
                      style={{
                        fontSize: '0.78rem',
                        color:
                          copyStatus === 'error'
                            ? 'var(--color-danger)'
                            : 'var(--color-success)',
                      }}
                    >
                      {copyMessage}
                    </span>
                  )}
                </div>
              </div>
            ) : (
              <div className="disclaimer-box mb-md">
                API key metadata was provisioned, but no plaintext secret was returned in the
                response.
              </div>
            )}

            <div className="flex" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn btn-ghost" onClick={handleClose}>
                Done &amp; Clear Key
              </button>
            </div>
          </div>
        ) : (
          <form onSubmit={handleSubmit} noValidate>
            <div className="mb-md">
              <label htmlFor="create-apikey-name" style={ADMIN_FIELD_LABEL_STYLE}>
                Key Name
              </label>
              <input
                ref={nameInputRef}
                id="create-apikey-name"
                name="name"
                type="text"
                autoComplete="off"
                required
                maxLength={MAX_API_KEY_NAME_LENGTH}
                placeholder="e.g. prod-log-shipper"
                value={name}
                onChange={(e) => {
                  setName(e.target.value)
                  if (fieldErrors.name) setFieldErrors((p) => ({ ...p, name: '' }))
                  if (submitError) setSubmitError('')
                }}
                disabled={submitting}
                aria-invalid={Boolean(fieldErrors.name)}
                style={{
                  ...ADMIN_INPUT_STYLE,
                  borderColor: fieldErrors.name ? 'var(--color-danger)' : 'var(--color-border)',
                }}
              />
              {fieldErrors.name && (
                <div role="alert" style={ADMIN_FIELD_ERROR_STYLE}>
                  {fieldErrors.name}
                </div>
              )}
            </div>

            <div className="mb-lg">
              <label htmlFor="create-apikey-expires" style={ADMIN_FIELD_LABEL_STYLE}>
                Expiration (Optional, Local Time → Converted to UTC)
              </label>
              <div className="flex gap-xs">
                <input
                  id="create-apikey-expires"
                  name="expires_at"
                  type="datetime-local"
                  value={expiresAtInput}
                  onChange={(e) => {
                    setExpiresAtInput(e.target.value)
                    if (fieldErrors.expiresAt) setFieldErrors((p) => ({ ...p, expiresAt: '' }))
                    if (submitError) setSubmitError('')
                  }}
                  disabled={submitting}
                  aria-invalid={Boolean(fieldErrors.expiresAt)}
                  style={{
                    ...ADMIN_INPUT_STYLE,
                    flex: 1,
                    minWidth: 0,
                    borderColor: fieldErrors.expiresAt
                      ? 'var(--color-danger)'
                      : 'var(--color-border)',
                  }}
                />
                {expiresAtInput && (
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => {
                      setExpiresAtInput('')
                      setFieldErrors((p) => ({ ...p, expiresAt: '' }))
                    }}
                    disabled={submitting}
                  >
                    Clear
                  </button>
                )}
              </div>
              <div className="text-dim" style={{ marginTop: 4, fontSize: '0.73rem' }}>
                Leave empty for a non-expiring key (revocable manually at any time). Role is fixed
                to <span className="text-mono">INGESTOR</span>.
              </div>
              {fieldErrors.expiresAt && (
                <div role="alert" style={ADMIN_FIELD_ERROR_STYLE}>
                  {fieldErrors.expiresAt}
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
                {submitting ? 'Provisioning Key…' : 'Create API Key'}
              </button>
            </div>
          </form>
        )}
      </section>
    </div>
  )
}
