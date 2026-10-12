import { useEffect, useState } from 'react'
import api from '../api.js'

function pct(n) {
  if (n == null || Number.isNaN(n)) return '—'
  return `${(n * 100).toFixed(1)}%`
}

function MetricTile({ label, value }) {
  return (
    <div className="tile">
      <div className="tile-value">{value}</div>
      <div className="tile-label">{label}</div>
    </div>
  )
}

export default function ModelTab({ cweCatalog }) {
  const [stats, setStats] = useState(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    let active = true
    ;(async () => {
      try {
        const s = await api.stats()
        if (active) setStats(s)
      } catch (e) {
        if (active) setError(e.message || 'Failed to load model stats.')
      } finally {
        if (active) setLoading(false)
      }
    })()
    return () => {
      active = false
    }
  }, [])

  if (loading) return <div className="tab-panel"><p className="muted">Loading model stats…</p></div>
  if (error) return <div className="tab-panel"><p className="error-text">{error}</p></div>

  const vuln = stats?.model?.vuln || {}
  const cm = vuln.confusion_matrix || [[null, null], [null, null]]
  const [[tn, fp], [fn, tp]] = cm
  const catalogEntries = Object.entries(cweCatalog || {})

  return (
    <div className="tab-panel">
      <div className="card">
        <h3 className="card-title">Vulnerability model metrics</h3>
        <div className="tiles">
          <MetricTile label="Precision" value={pct(vuln.precision)} />
          <MetricTile label="Recall" value={pct(vuln.recall)} />
          <MetricTile label="F1 score" value={pct(vuln.f1)} />
          <MetricTile label="ROC AUC" value={vuln.roc_auc != null ? vuln.roc_auc.toFixed(3) : '—'} />
          <MetricTile label="Samples" value={stats?.model?.n_samples ?? '—'} />
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <h3 className="card-title">Confusion matrix</h3>
          <div className="confusion">
            <div className="cm-cell cm-good">
              <span className="cm-num">{tn ?? '—'}</span>
              <span className="cm-tag">True Negative</span>
            </div>
            <div className="cm-cell cm-bad">
              <span className="cm-num">{fp ?? '—'}</span>
              <span className="cm-tag">False Positive</span>
            </div>
            <div className="cm-cell cm-bad">
              <span className="cm-num">{fn ?? '—'}</span>
              <span className="cm-tag">False Negative</span>
            </div>
            <div className="cm-cell cm-good">
              <span className="cm-num">{tp ?? '—'}</span>
              <span className="cm-tag">True Positive</span>
            </div>
          </div>
        </div>

        <div className="card">
          <h3 className="card-title">Detectors & CWE classes</h3>
          <p className="muted small">Detectors</p>
          <div className="chip-row">
            {(stats?.detectors || []).length
              ? stats.detectors.map((d) => <span key={d} className="chip">{d}</span>)
              : <span className="muted">none</span>}
          </div>
          <p className="muted small" style={{ marginTop: '0.75rem' }}>CWE classes</p>
          <div className="chip-row">
            {(stats?.model?.cwe?.classes || []).length
              ? stats.model.cwe.classes.map((c) => <span key={c} className="chip">{c}</span>)
              : <span className="muted">none</span>}
          </div>
        </div>
      </div>

      <div className="card">
        <h3 className="card-title">CWE knowledge base</h3>
        {catalogEntries.length === 0 ? (
          <p className="muted">Knowledge base unavailable.</p>
        ) : (
          <div className="grid-3">
            {catalogEntries.map(([cwe, info]) => (
              <div className="subcard cwe-card" key={cwe}>
                <span className="badge badge-blue">{cwe}</span>
                {info?.category && <p className="cwe-category">{info.category}</p>}
                {info?.advice && <p className="muted small">{info.advice}</p>}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
