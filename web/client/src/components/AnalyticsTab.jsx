import { useEffect, useState } from 'react'
import api from '../api.js'
import BarChart from './BarChart.jsx'

function pct(n) {
  if (n == null || Number.isNaN(n)) return '—'
  return `${Math.round(n * 100)}%`
}

export default function AnalyticsTab() {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)

  const load = async () => {
    setLoading(true)
    setError('')
    try {
      setData(await api.analytics())
    } catch (e) {
      setError(e.message || 'Failed to load analytics.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  if (loading) return <div className="tab-panel"><p className="muted">Loading analytics…</p></div>
  if (error) return <div className="tab-panel"><p className="error-text">{error}</p></div>
  if (!data) return null

  const recent = data.recent_detections || []

  return (
    <div className="tab-panel">
      <div className="grid-3">
        <BarChart title="CWE distribution" data={data.cwe_distribution} color="#4f9cf9" />
        <BarChart title="By language" data={data.language_distribution} color="#3fb950" />
        <BarChart title="Data sources" data={data.source_distribution} color="#c586f0" />
      </div>

      <div className="card">
        <h3 className="card-title">Recent detections</h3>
        {recent.length === 0 ? (
          <p className="muted">No recent detections.</p>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Language</th>
                  <th>Verdict</th>
                  <th>Score</th>
                  <th>CWE</th>
                </tr>
              </thead>
              <tbody>
                {recent.map((r, i) => (
                  <tr key={i}>
                    <td className="muted small">{r.time || '—'}</td>
                    <td>{r.language || '—'}</td>
                    <td>
                      <span className={`badge ${r.is_vulnerable ? 'badge-red' : 'badge-green'}`}>
                        {r.is_vulnerable ? 'Vulnerable' : 'Safe'}
                      </span>
                    </td>
                    <td>{pct(r.score)}</td>
                    <td>{r.predicted_cwe || '—'}</td>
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
