import { useCallback, useEffect, useState } from 'react'
import api from '../api.js'

function pct(n) {
  if (n == null || Number.isNaN(n)) return '—'
  return `${Math.round(n * 100)}%`
}

export default function HistoryTab() {
  const [rows, setRows] = useState([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const data = await api.history(25)
      setRows(Array.isArray(data) ? data : [])
    } catch (e) {
      // History is MongoDB-backed and may be unavailable — show empty state, do not crash.
      setError(e.message || 'Could not load scan history.')
      setRows([])
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  return (
    <div className="tab-panel">
      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Scan history <span className="muted small">(MongoDB)</span></h3>
          <button className="btn btn-ghost btn-sm" onClick={load} type="button" disabled={loading}>
            {loading ? 'Refreshing…' : 'Refresh'}
          </button>
        </div>

        {error && <p className="error-text">{error}</p>}

        {!loading && rows.length === 0 && !error && (
          <div className="empty-state">
            <p className="muted">No scans recorded yet.</p>
            <p className="muted small">Run an analysis on the Scan tab — results are persisted to MongoDB and appear here.</p>
          </div>
        )}

        {rows.length > 0 && (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Language</th>
                  <th>Verdict</th>
                  <th>Score</th>
                  <th>CWE</th>
                  <th>Matched CVE</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r._id || `${r.time}-${r.language}`}>
                    <td className="muted small">{r.time || '—'}</td>
                    <td>{r.language || '—'}</td>
                    <td>
                      <span className={`badge ${r.is_vulnerable ? 'badge-red' : 'badge-green'}`}>
                        {r.is_vulnerable ? 'Vulnerable' : 'Safe'}
                      </span>
                    </td>
                    <td>{pct(r.score)}</td>
                    <td>{r.predicted_cwe || '—'}</td>
                    <td className="mono small">{r.matched_cve || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
