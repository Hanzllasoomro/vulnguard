import { useEffect, useState } from 'react'
import api from '../../api.js'

const DASH = '—'

function pct(n, digits = 1) {
  if (n == null || Number.isNaN(Number(n))) return DASH
  return `${(Number(n) * 100).toFixed(digits)}%`
}

export default function StatBar() {
  const [stats, setStats] = useState(null)
  const [health, setHealth] = useState(null)

  useEffect(() => {
    let active = true
    // Fetch both independently so one failing does not blank the other.
    api.stats().then((s) => active && setStats(s)).catch(() => active && setStats(null))
    api.health().then((h) => active && setHealth(h)).catch(() => active && setHealth(null))
    return () => {
      active = false
    }
  }, [])

  const total =
    health?.dataset?.total ??
    stats?.model?.n_samples ??
    stats?.dataset?.total ??
    null

  const f1 = stats?.model?.vuln?.f1
  const cweAcc = stats?.model?.cwe?.hybrid_accuracy

  const items = [
    { value: total != null ? String(total) : DASH, label: 'Training samples' },
    { value: pct(f1), label: 'Vuln model F1' },
    { value: pct(cweAcc), label: 'CWE accuracy' },
    { value: '4', label: 'Languages' },
  ]

  return (
    <section className="statbar" id="metrics" aria-label="Live model metrics">
      <div className="statbar-inner">
        <div className="statbar-head">
          <h2 className="section-eyebrow">Live metrics</h2>
          <p className="statbar-note">Pulled live from the running detection service. Dashes appear if it is offline.</p>
        </div>
        <div className="statbar-grid">
          {items.map((it) => (
            <div className="stat" key={it.label}>
              <div className="stat-value">{it.value}</div>
              <div className="stat-label">{it.label}</div>
            </div>
          ))}
        </div>
      </div>
    </section>
  )
}
