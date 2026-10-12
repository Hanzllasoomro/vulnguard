import { useState } from 'react'
import api from '../api.js'
import BarChart from './BarChart.jsx'

function pct(n) {
  if (n == null || Number.isNaN(n)) return '—'
  return `${Math.round(n * 100)}%`
}

// Derive a filesystem-safe base name from the scanned target so the download
// gets a sensible "vulnguard-<repo>.sarif". Falls back to "vulnguard".
function safeRepoName(target) {
  if (!target) return 'vulnguard'
  // Strip protocol / host, keep the owner/repo-ish tail.
  let name = String(target).trim()
  try {
    if (/^https?:\/\//i.test(name)) {
      name = new URL(name).pathname
    }
  } catch {
    /* not a URL; use as-is */
  }
  name = name
    .replace(/\.git$/i, '')
    .replace(/^\/+|\/+$/g, '')
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '')
  return name || 'vulnguard'
}

export default function RepoScanTab() {
  const [url, setUrl] = useState('')
  const [maxFiles, setMaxFiles] = useState(150)
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [copied, setCopied] = useState(false)

  const scan = async () => {
    if (!url.trim()) {
      setError('Please enter a GitHub repository URL.')
      return
    }
    const n = Math.max(1, Math.min(1000, Number(maxFiles) || 150))
    setLoading(true)
    setError('')
    setResult(null)
    setCopied(false)
    try {
      const data = await api.scanGithub(url.trim(), n)
      setResult(data)
    } catch (e) {
      setError(e.message || 'Scan failed. The repository may be private, invalid, or rate-limited.')
    } finally {
      setLoading(false)
    }
  }

  const sarifFilename = `vulnguard-${safeRepoName(result?.summary?.target)}.sarif`

  const downloadSarif = () => {
    if (!result?.sarif) return
    const json = JSON.stringify(result.sarif, null, 2)
    const blob = new Blob([json], { type: 'application/json' })
    const href = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = href
    a.download = sarifFilename
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(href)
  }

  const copySarif = async () => {
    if (!result?.sarif) return
    try {
      await navigator.clipboard.writeText(JSON.stringify(result.sarif, null, 2))
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch {
      /* clipboard may be unavailable; ignore */
    }
  }

  const summary = result?.summary
  const findings = result?.findings || []
  const vulnCount = summary?.vulnerable_findings ?? findings.length
  const byCwe = summary?.by_cwe || {}
  const byLang = summary?.by_language || {}
  const hasCwe = Object.keys(byCwe).length > 0
  const hasLang = Object.keys(byLang).length > 0

  return (
    <div className="tab-panel">
      <div className="card">
        <h3 className="card-title">Scan a GitHub repository</h3>
        <div className="repo-input">
          <label className="field repo-input-url">
            <span className="field-label">Repository URL</span>
            <input
              className="text-input"
              type="text"
              inputMode="url"
              placeholder="https://github.com/owner/repo"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter' && !loading) scan() }}
              disabled={loading}
            />
          </label>
          <label className="field repo-input-max">
            <span className="field-label">Max files</span>
            <input
              className="text-input"
              type="number"
              min={1}
              max={1000}
              value={maxFiles}
              onChange={(e) => setMaxFiles(e.target.value)}
              disabled={loading}
            />
          </label>
          <button className="btn btn-primary" onClick={scan} disabled={loading} type="button">
            {loading ? (
              <span className="btn-loading"><span className="spinner" /> Scanning…</span>
            ) : (
              'Scan repository'
            )}
          </button>
        </div>

        <p className="muted small">
          Tip: without a GitHub token the public API is rate-limited to ~60 requests/hour.
        </p>

        {loading && (
          <p className="muted repo-scan-status">
            <span className="spinner" /> Cloning file tree and scanning… this can take up to a minute.
          </p>
        )}

        {error && <p className="error-text">{error}</p>}
      </div>

      {result && summary && (
        <>
          <div className="card">
            <div className="tiles">
              <div className="tile">
                <div className="tile-value">{summary.files_scanned ?? '—'}</div>
                <div className="tile-label">Files scanned</div>
              </div>
              <div className="tile">
                <div className="tile-value">{summary.functions_scanned ?? '—'}</div>
                <div className="tile-label">Functions scanned</div>
              </div>
              <div className="tile">
                <div
                  className="tile-value"
                  style={vulnCount > 0 ? { color: 'var(--red)' } : undefined}
                >
                  {vulnCount}
                </div>
                <div className="tile-label">Vulnerable findings</div>
              </div>
              <div className="tile">
                <div className="tile-value tile-value-sm" title={summary.target}>
                  {summary.target || '—'}
                </div>
                <div className="tile-label">Target</div>
              </div>
            </div>

            <div className="sarif-actions">
              <button className="btn btn-primary btn-sm" type="button" onClick={downloadSarif} disabled={!result.sarif}>
                Download SARIF
              </button>
              <button className="btn btn-ghost btn-sm" type="button" onClick={copySarif} disabled={!result.sarif}>
                {copied ? 'Copied!' : 'Copy SARIF'}
              </button>
              {result.sarif && <span className="muted small">{sarifFilename}</span>}
            </div>
          </div>

          {(hasCwe || hasLang) && (
            <div className="grid-2">
              {hasCwe && <BarChart title="By CWE" data={byCwe} color="#4f9cf9" />}
              {hasLang && <BarChart title="By language" data={byLang} color="#3fb950" />}
            </div>
          )}

          <div className="card">
            <h3 className="card-title">Findings</h3>
            {findings.length === 0 ? (
              <p className="muted">No vulnerabilities found 🎉</p>
            ) : (
              <div className="table-wrap" style={{ maxHeight: '520px', overflow: 'auto' }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>File</th>
                      <th>Function</th>
                      <th>Language</th>
                      <th>CWE</th>
                      <th>Score</th>
                      <th>Signals</th>
                    </tr>
                  </thead>
                  <tbody>
                    {findings.map((f, i) => (
                      <tr key={i}>
                        <td className="mono">{`${f.file}:${f.start_line}`}</td>
                        <td className="mono">{f.func_name || '—'}</td>
                        <td>{f.language || '—'}</td>
                        <td>
                          {f.cwe ? <span className="badge badge-blue">{f.cwe}</span> : '—'}
                        </td>
                        <td>{pct(f.score)}</td>
                        <td className="muted small">
                          {(f.signals || []).slice(0, 2).join(', ') || '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  )
}
