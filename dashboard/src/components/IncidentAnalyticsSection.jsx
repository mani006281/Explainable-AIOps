import { useMemo, useState } from 'react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'

const VALID_GRANULARITY_OPTIONS = Object.freeze([
  { value: 'auto', label: 'Auto' },
  { value: 'hour', label: 'Hourly' },
  { value: 'day', label: 'Daily' },
])

const CHART_MODE_OPTIONS = Object.freeze([
  { value: 'severity', label: 'Severity' },
  { value: 'status', label: 'Status' },
])

const SEVERITY_SERIES = Object.freeze([
  { key: 'Critical', label: 'Critical', color: 'var(--color-danger)' },
  { key: 'High', label: 'High', color: 'var(--color-warning)' },
  { key: 'Medium', label: 'Medium', color: 'var(--color-info)' },
  { key: 'Low', label: 'Low', color: 'var(--color-accent)' },
])

const STATUS_SERIES = Object.freeze([
  { key: 'Open', label: 'Open', color: 'var(--color-danger)' },
  { key: 'Acknowledged', label: 'Acknowledged', color: 'var(--color-warning)' },
  { key: 'Resolved', label: 'Resolved', color: 'var(--color-success)' },
])

const AGING_BUCKETS = Object.freeze([
  { key: 'under_1h', label: 'Under 1 hour', toneClass: 'is-fresh' },
  { key: 'h1_to_24h', label: '1\u201324 hours', toneClass: 'is-moderate' },
  { key: 'd1_to_7d', label: '1\u20137 days', toneClass: 'is-elevated' },
  { key: 'over_7d', label: 'Over 7 days', toneClass: 'is-stale' },
])

const UTC_MONTH_NAMES = Object.freeze([
  'Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun',
  'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec',
])

function toFiniteNumber(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

function formatCount(value) {
  const num = toFiniteNumber(value)
  return num === null ? '\u2014' : num.toLocaleString('en-US')
}

function formatDurationSeconds(seconds) {
  const num = toFiniteNumber(seconds)
  if (num === null || num < 0) return '\u2014'
  if (num > 0 && num < 1) return '< 1s'

  const rounded = Math.round(num)
  if (rounded < 60) return `${rounded}s`

  const totalMinutes = Math.floor(rounded / 60)
  const remSeconds = rounded % 60
  if (totalMinutes < 60) {
    return remSeconds > 0 ? `${totalMinutes}m ${remSeconds}s` : `${totalMinutes}m`
  }

  const totalHours = Math.floor(totalMinutes / 60)
  const remMinutes = totalMinutes % 60
  if (totalHours < 24) {
    return remMinutes > 0 ? `${totalHours}h ${remMinutes}m` : `${totalHours}h`
  }

  const days = Math.floor(totalHours / 24)
  const remHours = totalHours % 24
  return remHours > 0 ? `${days}d ${remHours}h` : `${days}d`
}

function formatUtcBucket(bucketUtc, bucketGranularity) {
  if (!bucketUtc) {
    return { shortLabel: '\u2014', fullLabel: '\u2014' }
  }
  const dateObj = new Date(bucketUtc)
  if (Number.isNaN(dateObj.getTime())) {
    const raw = String(bucketUtc)
    return { shortLabel: raw, fullLabel: raw }
  }

  const pad2 = (n) => String(n).padStart(2, '0')
  const year = dateObj.getUTCFullYear()
  const monthIdx = dateObj.getUTCMonth()
  const monthNum = pad2(monthIdx + 1)
  const monthName = UTC_MONTH_NAMES[monthIdx] ?? monthNum
  const day = pad2(dateObj.getUTCDate())
  const hour = pad2(dateObj.getUTCHours())

  if (bucketGranularity === 'hour') {
    return {
      shortLabel: `${monthName} ${day} ${hour}:00Z`,
      fullLabel: `${year}-${monthNum}-${day} ${hour}:00 UTC`,
    }
  }
  return {
    shortLabel: `${monthName} ${day}`,
    fullLabel: `${year}-${monthNum}-${day} UTC`,
  }
}

function TrendChartTooltip({ active, payload }) {
  if (!active || !payload?.length) return null
  const row = payload[0]?.payload
  if (!row) return null

  return (
    <div className="custom-tooltip analytics-tooltip">
      <div className="analytics-tooltip-title">{row.fullLabel}</div>
      <div className="analytics-tooltip-total">
        <span>Total Incidents</span>
        <span className="text-mono">{formatCount(row.total)}</span>
      </div>
      {payload.map((entry) => (
        <div key={entry.dataKey} className="analytics-tooltip-row">
          <span>{entry.name}</span>
          <span className="text-mono">{formatCount(entry.value)}</span>
        </div>
      ))}
    </div>
  )
}

function DistributionChartTooltip({ active, payload }) {
  if (!active || !payload?.length) return null
  const item = payload[0]?.payload
  if (!item) return null

  return (
    <div className="custom-tooltip analytics-tooltip">
      <div className="analytics-tooltip-title">{item.label}</div>
      <div className="analytics-tooltip-row">
        <span>Incidents</span>
        <span className="text-mono">{formatCount(item.count)}</span>
      </div>
      <div className="analytics-tooltip-row">
        <span>Share</span>
        <span className="text-mono">{item.shareLabel}</span>
      </div>
    </div>
  )
}

function DistributionCard({ title, subtitle, items, totalCount, emptyText }) {
  const maxValue = useMemo(() => {
    const highest = items.reduce((acc, item) => Math.max(acc, item.count), 0)
    return highest > 0 ? highest : 1
  }, [items])

  const hasAny = totalCount > 0 || items.some((item) => item.count > 0)

  return (
    <div className="card analytics-card">
      <div className="analytics-card-head">
        <div>
          <h3 className="card-title analytics-card-title">{title}</h3>
          {subtitle && <p className="analytics-card-subtitle">{subtitle}</p>}
        </div>
        <span className="badge badge-muted text-mono">
          Total: {formatCount(totalCount)}
        </span>
      </div>

      {!hasAny ? (
        <div className="empty-state analytics-empty-compact">
          <p>{emptyText}</p>
        </div>
      ) : (
        <>
          <div className="analytics-chart-wrapper analytics-chart-wrapper--compact">
            <ResponsiveContainer width="100%" height={175}>
              <BarChart
                data={items}
                layout="vertical"
                margin={{ top: 4, right: 20, bottom: 4, left: 4 }}
              >
                <CartesianGrid
                  strokeDasharray="3 3"
                  stroke="var(--color-border-soft)"
                  horizontal={false}
                />
                <XAxis
                  type="number"
                  allowDecimals={false}
                  domain={[0, maxValue]}
                  tick={{ fill: 'var(--color-text-dim)', fontSize: 11 }}
                />
                <YAxis
                  type="category"
                  dataKey="label"
                  width={98}
                  tick={{ fill: 'var(--color-text-muted)', fontSize: 11 }}
                />
                <Tooltip content={<DistributionChartTooltip />} cursor={false} />
                <Bar dataKey="count" radius={[0, 4, 4, 0]} maxBarSize={22}>
                  {items.map((item) => (
                    <Cell key={item.key} fill={item.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>

          <div className="analytics-summary-strip">
            {items.map((item) => (
              <div key={item.key} className="analytics-summary-pill">
                <span className={`analytics-dot ${item.dotClass}`} aria-hidden="true" />
                <span>{item.label}:</span>
                <strong className="text-mono">{formatCount(item.count)}</strong>
                <span className="text-dim text-mono">({item.shareLabel})</span>
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  )
}

export default function IncidentAnalyticsSection({
  loading = false,
  error = null,
  data = null,
  onEndpointSelect,
  onGranularityChange,
  granularity,
}) {
  const [chartMode, setChartMode] = useState('severity')

  const meta =
    data?.metadata && typeof data.metadata === 'object' ? data.metadata : data

  const storageMode =
    typeof meta?.storage_mode === 'string' ? meta.storage_mode : null
  const isMemoryFallback = storageMode === 'memory_fallback'
  const partialCoverage = Boolean(meta?.partial_coverage)
  const fallbackCapacity = toFiniteNumber(meta?.fallback_capacity)
  const activeFilterPath =
    typeof meta?.filters?.path === 'string' && meta.filters.path.trim()
      ? meta.filters.path.trim()
      : null

  const requestedGranularity =
    granularity === 'auto' || granularity === 'hour' || granularity === 'day'
      ? granularity
      : 'auto'

  const effectiveBucketGranularity =
    meta?.granularity === 'hour' || meta?.granularity === 'day'
      ? meta.granularity
      : requestedGranularity === 'hour'
        ? 'hour'
        : 'day'

  const canChangeGranularity = typeof onGranularityChange === 'function'
  const canSelectEndpoint = typeof onEndpointSelect === 'function'

  const overview = data?.overview ?? null
  const totalIncidents = toFiniteNumber(overview?.total_incidents)
  const openIncidents = toFiniteNumber(overview?.open_incidents)
  const acknowledgedIncidents = toFiniteNumber(overview?.acknowledged_incidents)
  const resolvedIncidents = toFiniteNumber(overview?.resolved_incidents)
  const criticalHighIncidents = toFiniteNumber(overview?.critical_high_incidents)
  const triagedIncidents = toFiniteNumber(overview?.triaged_incidents)

  const trendRows = useMemo(() => {
    const rawTrends = Array.isArray(data?.trends) ? data.trends : []
    return rawTrends.map((bucket) => {
      const { shortLabel, fullLabel } = formatUtcBucket(
        bucket?.bucket_utc,
        effectiveBucketGranularity
      )
      const sev = bucket?.severity_counts ?? {}
      const st = bucket?.status_counts ?? {}
      return {
        bucket_utc: bucket?.bucket_utc ?? fullLabel,
        label: shortLabel,
        fullLabel,
        total: toFiniteNumber(bucket?.total) ?? 0,
        Critical: toFiniteNumber(sev.Critical) ?? 0,
        High: toFiniteNumber(sev.High) ?? 0,
        Medium: toFiniteNumber(sev.Medium) ?? 0,
        Low: toFiniteNumber(sev.Low) ?? 0,
        Open: toFiniteNumber(st.Open) ?? 0,
        Acknowledged: toFiniteNumber(st.Acknowledged) ?? 0,
        Resolved: toFiniteNumber(st.Resolved) ?? 0,
      }
    })
  }, [data?.trends, effectiveBucketGranularity])

  const severityDist = useMemo(() => {
    const counts = overview?.severity_counts ?? {}
    const total = toFiniteNumber(overview?.total_incidents) ?? 0
    return SEVERITY_SERIES.map((item) => {
      const count = toFiniteNumber(counts[item.key]) ?? 0
      const pct = total > 0 ? Math.round((count / total) * 100) : 0
      return {
        key: item.key,
        label: item.label,
        color: item.color,
        dotClass: `analytics-dot--${item.key.toLowerCase()}`,
        count,
        shareLabel: `${pct}%`,
      }
    })
  }, [overview])

  const statusDist = useMemo(() => {
    const counts = overview?.status_counts ?? {}
    const total = toFiniteNumber(overview?.total_incidents) ?? 0
    return STATUS_SERIES.map((item) => {
      const count = toFiniteNumber(counts[item.key]) ?? 0
      const pct = total > 0 ? Math.round((count / total) * 100) : 0
      return {
        key: item.key,
        label: item.label,
        color: item.color,
        dotClass: `analytics-dot--${item.key.toLowerCase()}`,
        count,
        shareLabel: `${pct}%`,
      }
    })
  }, [overview])

  const endpointRows = useMemo(() => {
    return Array.isArray(data?.endpoints) ? data.endpoints : []
  }, [data?.endpoints])

  const resolution = data?.resolution ?? null
  const ttrAvailable = resolution?.available === true && !isMemoryFallback
  const resolvedTotal = toFiniteNumber(resolution?.resolved_total)
  const measuredResolvedCount = toFiniteNumber(resolution?.measured_resolved_count)
  const unmeasuredResolvedCount = toFiniteNumber(resolution?.unmeasured_resolved_count)
  const avgResolutionSeconds = toFiniteNumber(resolution?.avg_resolution_seconds)
  const medianResolutionSeconds = toFiniteNumber(resolution?.median_resolution_seconds)

  const aging = data?.aging ?? null
  const unresolvedTotal = toFiniteNumber(aging?.unresolved_total) ?? 0
  const oldestOpenAgeSeconds = toFiniteNumber(aging?.oldest_open_age_seconds)
  const agingItems = useMemo(() => {
    return AGING_BUCKETS.map((bucket) => {
      const count = toFiniteNumber(aging?.[bucket.key]) ?? 0
      const pct = unresolvedTotal > 0 ? Math.round((count / unresolvedTotal) * 100) : 0
      return {
        ...bucket,
        count,
        pct,
      }
    })
  }, [aging, unresolvedTotal])

  const activeSeries = chartMode === 'status' ? STATUS_SERIES : SEVERITY_SERIES
  const hasInitialLoading = loading && !data
  const hasEmptyResponse = !loading && !data

  return (
    <section className="analytics-section mb-lg" aria-label="Incident Analytics">
      <div className="analytics-header">
        <div>
          <div className="section-title analytics-section-heading">
            Incident Analytics
          </div>
          <p className="analytics-subtitle">
            Backend-aggregated incident trends, endpoint impact, resolution speed, and unresolved backlog aging (UTC).
          </p>
        </div>

        <div className="analytics-header-meta">
          {loading && data && (
            <span className="badge badge-info" role="status">
              Refreshing&hellip;
            </span>
          )}
          {storageMode && (
            <span
              className={`badge ${isMemoryFallback ? 'badge-warning' : 'badge-info'}`}
              title="Incident analytics storage backend"
            >
              Storage: {storageMode}
            </span>
          )}
          {data && (
            <span className="badge badge-muted">
              Buckets: {effectiveBucketGranularity === 'hour' ? 'Hourly (UTC)' : 'Daily (UTC)'}
            </span>
          )}
        </div>
      </div>

      {error && (
        <div className="error-banner" role="alert">
          <span>&#9888; Failed to load incident analytics: {error}</span>
        </div>
      )}

      {data && isMemoryFallback && (
        <div className="warning-banner" role="status">
          <span>
            <strong>Memory fallback active:</strong> Analytics are limited to the retained
            in-memory incident history
            {fallbackCapacity !== null ? ` (up to ${fallbackCapacity} incidents)` : ''}.
            Persistent lifecycle event history is unavailable in fallback mode, so
            Time-to-Resolution (TTR) measurements cannot be computed.
          </span>
        </div>
      )}

      {data && !isMemoryFallback && partialCoverage && (
        <div className="disclaimer-box mb-md" role="note">
          <strong>Partial coverage notice:</strong> Analytics results for this scope were
          bounded by backend trend-bucket or TTR sampling limits. Narrow the time window
          for full granularity.
        </div>
      )}

      {hasInitialLoading && (
        <div className="card">
          <div className="loading-state" role="status">
            <div className="spinner" />
            <span>Loading incident analytics&hellip;</span>
          </div>
        </div>
      )}

      {!hasInitialLoading && hasEmptyResponse && !error && (
        <div className="card">
          <div className="empty-state">
            <div className="empty-icon" aria-hidden="true">&#128202;</div>
            <p>No incident analytics data is available for this view yet.</p>
          </div>
        </div>
      )}

      {data && (
        <>
          {/* 1. Overview KPI Cards */}
          <div className="grid-6 mb-lg" aria-label="Incident overview KPIs">
            <div className="card analytics-kpi-card">
              <div className="card-title">Total Incidents</div>
              <div className="metric-value analytics-kpi-value">
                {formatCount(totalIncidents)}
              </div>
              <div className="metric-label">matching analytics scope</div>
            </div>

            <div className="card analytics-kpi-card">
              <div className="card-title">Open</div>
              <div
                className={`metric-value analytics-kpi-value ${
                  (openIncidents ?? 0) > 0 ? 'analytics-kpi-value--danger' : 'analytics-kpi-value--success'
                }`}
              >
                {formatCount(openIncidents)}
              </div>
              <div className="metric-label">awaiting triage</div>
            </div>

            <div className="card analytics-kpi-card">
              <div className="card-title">Acknowledged</div>
              <div className="metric-value analytics-kpi-value analytics-kpi-value--warning">
                {formatCount(acknowledgedIncidents)}
              </div>
              <div className="metric-label">active investigation</div>
            </div>

            <div className="card analytics-kpi-card">
              <div className="card-title">Resolved</div>
              <div className="metric-value analytics-kpi-value analytics-kpi-value--success">
                {formatCount(resolvedIncidents)}
              </div>
              <div className="metric-label">closed incidents</div>
            </div>

            <div className="card analytics-kpi-card">
              <div className="card-title">Critical + High</div>
              <div
                className={`metric-value analytics-kpi-value ${
                  (criticalHighIncidents ?? 0) > 0 ? 'analytics-kpi-value--danger' : ''
                }`}
              >
                {formatCount(criticalHighIncidents)}
              </div>
              <div className="metric-label">high-severity impact</div>
            </div>

            <div className="card analytics-kpi-card">
              <div className="card-title">Triaged</div>
              <div className="metric-value analytics-kpi-value analytics-kpi-value--accent">
                {formatCount(triagedIncidents)}
              </div>
              <div className="metric-label">with RCA or mitigation</div>
            </div>
          </div>

          {/* 2. Incident Trend Chart */}
          <div className="card analytics-card mb-lg">
            <div className="analytics-card-head">
              <div>
                <h3 className="card-title analytics-card-title">Incident Trend (UTC)</h3>
                <p className="analytics-card-subtitle">
                  {effectiveBucketGranularity === 'hour'
                    ? 'Hourly UTC bucket counts'
                    : 'Daily UTC bucket counts'}
                  {' \u00b7 '}
                  Grouped by {chartMode === 'status' ? 'lifecycle status' : 'severity'}
                </p>
              </div>

              <div className="analytics-controls">
                <div
                  className="analytics-control-group"
                  role="group"
                  aria-label="Trend breakdown mode"
                >
                  <span className="analytics-control-label">Mode:</span>
                  {CHART_MODE_OPTIONS.map((opt) => (
                    <button
                      key={opt.value}
                      type="button"
                      className={`filter-chip${chartMode === opt.value ? ' active' : ''}`}
                      aria-pressed={chartMode === opt.value}
                      onClick={() => setChartMode(opt.value)}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>

                <div
                  className="analytics-control-group"
                  role="group"
                  aria-label="Trend time bucket granularity"
                >
                  <span className="analytics-control-label">Bucket:</span>
                  {VALID_GRANULARITY_OPTIONS.map((opt) => (
                    <button
                      key={opt.value}
                      type="button"
                      className={`filter-chip${requestedGranularity === opt.value ? ' active' : ''}`}
                      aria-pressed={requestedGranularity === opt.value}
                      disabled={!canChangeGranularity || loading}
                      title={
                        canChangeGranularity
                          ? `Switch analytics granularity to ${opt.label}`
                          : 'Granularity control is managed by parent view'
                      }
                      onClick={() => {
                        if (canChangeGranularity) {
                          onGranularityChange(opt.value)
                        }
                      }}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {trendRows.length === 0 ? (
              <div className="empty-state analytics-empty-compact">
                <p>No incident trend buckets found for the current filters.</p>
              </div>
            ) : (
              <div className="analytics-chart-wrapper">
                <ResponsiveContainer width="100%" height={280}>
                  <BarChart
                    data={trendRows}
                    margin={{ top: 10, right: 16, bottom: 8, left: 0 }}
                  >
                    <CartesianGrid
                      strokeDasharray="3 3"
                      stroke="var(--color-border-soft)"
                      vertical={false}
                    />
                    <XAxis
                      dataKey="label"
                      tick={{ fill: 'var(--color-text-dim)', fontSize: 11 }}
                      minTickGap={24}
                    />
                    <YAxis
                      allowDecimals={false}
                      width={40}
                      tick={{ fill: 'var(--color-text-dim)', fontSize: 11 }}
                    />
                    <Tooltip content={<TrendChartTooltip />} />
                    <Legend wrapperStyle={{ fontSize: '0.78rem', paddingTop: 8 }} />
                    {activeSeries.map((series) => (
                      <Bar
                        key={series.key}
                        dataKey={series.key}
                        name={series.label}
                        stackId="incidents"
                        fill={series.color}
                        maxBarSize={36}
                      />
                    ))}
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>

          {/* 3. Severity and Status Distribution */}
          <div className="analytics-panels-grid mb-lg">
            <DistributionCard
              title="Severity Distribution"
              subtitle="Incident counts across severity tiers"
              items={severityDist}
              totalCount={totalIncidents ?? 0}
              emptyText="No incidents in current scope to summarize by severity."
            />

            <DistributionCard
              title="Status Distribution"
              subtitle="Incident counts across lifecycle states"
              items={statusDist}
              totalCount={totalIncidents ?? 0}
              emptyText="No incidents in current scope to summarize by status."
            />
          </div>

          {/* 4. Resolution Metrics & Unresolved Aging */}
          <div className="analytics-panels-grid mb-lg">
            <div className="card analytics-card">
              <div className="analytics-card-head">
                <div>
                  <h3 className="card-title analytics-card-title">Resolution Metrics (TTR)</h3>
                  <p className="analytics-card-subtitle">
                    Measured from incident detection to lifecycle Resolved transition
                  </p>
                </div>
                <span className={`badge ${ttrAvailable ? 'badge-success' : 'badge-warning'}`}>
                  {ttrAvailable ? 'Lifecycle Verified' : 'Unavailable'}
                </span>
              </div>

              {!ttrAvailable && (
                <div className="warning-banner" role="status">
                  <span>
                    Time-to-Resolution (TTR) metrics are unavailable. Memory fallback does
                    not retain the lifecycle event history needed to calculate resolution
                    times.
                  </span>
                </div>
              )}

              <div className="analytics-ttr-grid">
                <div className="analytics-ttr-stat">
                  <div className="metric-label">Average TTR</div>
                  <div
                    className={`analytics-ttr-value text-mono${
                      !ttrAvailable || avgResolutionSeconds === null
                        ? ' analytics-ttr-value--unavailable'
                        : ''
                    }`}
                  >
                    {!ttrAvailable
                      ? 'Unavailable'
                      : avgResolutionSeconds !== null
                        ? formatDurationSeconds(avgResolutionSeconds)
                        : '\u2014'}
                  </div>
                </div>

                <div className="analytics-ttr-stat">
                  <div className="metric-label">Median TTR</div>
                  <div
                    className={`analytics-ttr-value text-mono${
                      !ttrAvailable || medianResolutionSeconds === null
                        ? ' analytics-ttr-value--unavailable'
                        : ''
                    }`}
                  >
                    {!ttrAvailable
                      ? 'Unavailable'
                      : medianResolutionSeconds !== null
                        ? formatDurationSeconds(medianResolutionSeconds)
                        : '\u2014'}
                  </div>
                </div>

                <div className="analytics-ttr-stat">
                  <div className="metric-label">Measured Resolved</div>
                  <div
                    className={`analytics-ttr-value text-mono${
                      !ttrAvailable ? ' analytics-ttr-value--unavailable' : ''
                    }`}
                  >
                    {!ttrAvailable ? 'Unavailable' : formatCount(measuredResolvedCount)}
                  </div>
                </div>

                <div className="analytics-ttr-stat">
                  <div className="metric-label">Unmeasured Resolved</div>
                  <div className="analytics-ttr-value text-mono">
                    {formatCount(unmeasuredResolvedCount ?? resolvedTotal)}
                  </div>
                </div>
              </div>

              {ttrAvailable && resolvedTotal === 0 && (
                <p className="analytics-muted-note">
                  No resolved incidents exist in the current scope yet.
                </p>
              )}

              {ttrAvailable && (unmeasuredResolvedCount ?? 0) > 0 && (
                <p className="analytics-muted-note">
                  {formatCount(unmeasuredResolvedCount)} resolved{' '}
                  {unmeasuredResolvedCount === 1 ? 'incident lacks' : 'incidents lack'} a
                  recorded lifecycle transition to Resolved and{' '}
                  {unmeasuredResolvedCount === 1 ? 'is' : 'are'} excluded from TTR averages.
                </p>
              )}
            </div>

            <div className="card analytics-card">
              <div className="analytics-card-head">
                <div>
                  <h3 className="card-title analytics-card-title">Unresolved Incident Aging</h3>
                  <p className="analytics-card-subtitle">
                    Unresolved incidents only (Open &amp; Acknowledged; excludes Resolved)
                  </p>
                </div>
                <span className={`badge ${unresolvedTotal > 0 ? 'badge-warning' : 'badge-success'}`}>
                  {formatCount(unresolvedTotal)} Unresolved
                </span>
              </div>

              <div className="analytics-aging-summary">
                <div>
                  <span className="metric-label">Oldest Unresolved Age</span>
                  <div className="analytics-aging-oldest text-mono">
                    {oldestOpenAgeSeconds !== null
                      ? formatDurationSeconds(oldestOpenAgeSeconds)
                      : unresolvedTotal === 0
                        ? 'None (0 unresolved)'
                        : '\u2014'}
                  </div>
                </div>
                <div className="analytics-aging-resolved-ref">
                  <span className="metric-label">Resolved Excluded</span>
                  <div className="text-mono">{formatCount(resolvedIncidents)}</div>
                </div>
              </div>

              <div className="analytics-aging-list">
                {agingItems.map((bucket) => (
                  <div key={bucket.key} className="analytics-aging-row">
                    <div className="analytics-aging-row-head">
                      <span>{bucket.label}</span>
                      <span className="text-mono">
                        {formatCount(bucket.count)}{' '}
                        <span className="text-dim">({bucket.pct}%)</span>
                      </span>
                    </div>
                    <progress
                      className={`analytics-aging-progress ${bucket.toneClass}`}
                      max={unresolvedTotal > 0 ? unresolvedTotal : 1}
                      value={bucket.count}
                      aria-label={`${bucket.label}: ${bucket.count} unresolved incidents`}
                    />
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* 5. Top Affected Endpoints */}
          <div className="card analytics-card">
            <div className="analytics-card-head">
              <div>
                <h3 className="card-title analytics-card-title">Top Affected Endpoints</h3>
                <p className="analytics-card-subtitle">
                  {canSelectEndpoint
                    ? 'Select an endpoint to apply an analytics path filter'
                    : 'Grouped incident counts by request path'}
                </p>
              </div>
              {activeFilterPath && (
                <span className="badge badge-accent text-mono">
                  Filter: {activeFilterPath}
                </span>
              )}
            </div>

            {endpointRows.length === 0 ? (
              <div className="empty-state analytics-empty-compact">
                <p>No endpoint breakdown available for the current analytics scope.</p>
              </div>
            ) : (
              <div className="data-table-wrapper">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Endpoint / Path</th>
                      <th className="analytics-num-col">Total</th>
                      <th className="analytics-num-col">Open</th>
                      <th className="analytics-num-col">Critical</th>
                      <th className="analytics-num-col">High</th>
                    </tr>
                  </thead>
                  <tbody>
                    {endpointRows.map((ep, idx) => {
                      const epPath = typeof ep?.path === 'string' && ep.path ? ep.path : '/'
                      const totalVal = toFiniteNumber(ep?.total)
                      const openVal = toFiniteNumber(ep?.open_count)
                      const criticalVal = toFiniteNumber(ep?.severity_counts?.Critical)
                      const highVal = toFiniteNumber(ep?.severity_counts?.High)
                      const isActivePath = activeFilterPath === epPath

                      return (
                        <tr
                          key={`${epPath}-${idx}`}
                          className={isActivePath ? 'row-selected analytics-endpoint-row' : 'analytics-endpoint-row'}
                        >
                          <td className="text-mono">
                            {canSelectEndpoint ? (
                              <button
                                type="button"
                                className={`analytics-endpoint-btn${isActivePath ? ' is-active' : ''}`}
                                aria-pressed={isActivePath}
                                onClick={() => onEndpointSelect(epPath)}
                                title={`Select endpoint ${epPath} for analytics filtering`}
                              >
                                {epPath}
                              </button>
                            ) : (
                              <span>{epPath}</span>
                            )}
                          </td>
                          <td className="text-mono analytics-num-col">
                            {formatCount(totalVal)}
                          </td>
                          <td className="text-mono analytics-num-col">
                            <span className={(openVal ?? 0) > 0 ? 'text-warning' : 'text-muted'}>
                              {formatCount(openVal)}
                            </span>
                          </td>
                          <td className="text-mono analytics-num-col">
                            <span className={(criticalVal ?? 0) > 0 ? 'text-danger' : 'text-muted'}>
                              {formatCount(criticalVal)}
                            </span>
                          </td>
                          <td className="text-mono analytics-num-col">
                            <span className={(highVal ?? 0) > 0 ? 'text-warning' : 'text-muted'}>
                              {formatCount(highVal)}
                            </span>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </section>
  )
}
