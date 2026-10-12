import { useState, useEffect, useRef } from 'react'
import api from '../api.js'
import { SAMPLES, LANGUAGES, LANG_LABELS } from '../samples.js'

function pct(n) {
  if (n == null || Number.isNaN(n)) return '—'
  return `${Math.round(n * 100)}%`
}

// Map file extensions to a language value understood by the detector.
const EXT_LANG = {
  py: 'python', pyw: 'python',
  c: 'c', h: 'c',
  cpp: 'cpp', cc: 'cpp', cxx: 'cpp', hpp: 'cpp', hh: 'cpp',
  java: 'java',
  go: 'go',
  js: 'javascript', jsx: 'javascript', mjs: 'javascript', cjs: 'javascript',
  ts: 'typescript', tsx: 'typescript',
  php: 'php', phtml: 'php',
  rb: 'ruby',
  cs: 'csharp',
}

const MAX_FILE_BYTES = 1024 * 1024 // 1 MB

function langFromFilename(name) {
  const dot = name.lastIndexOf('.')
  if (dot < 0) return 'auto'
  const ext = name.slice(dot + 1).toLowerCase()
  return EXT_LANG[ext] || 'auto'
}

function VerdictBadge({ vulnerable }) {
  return (
    <span className={`badge ${vulnerable ? 'badge-red' : 'badge-green'}`}>
      {vulnerable ? 'Vulnerable' : 'Safe'}
    </span>
  )
}

function ScoreBar({ score }) {
  const value = Math.max(0, Math.min(1, score ?? 0))
  const color = value >= 0.5 ? '#ff6b6b' : '#3fb950'
  return (
    <div className="scorebar">
      <div className="scorebar-track">
        <div className="scorebar-fill" style={{ width: `${value * 100}%`, background: color }} />
      </div>
      <span className="scorebar-value">{pct(value)}</span>
    </div>
  )
}

function VerificationBadge({ verification }) {
  if (!verification) return null
  const status = (verification.status || '').toLowerCase()
  let cls = 'badge-blue'
  if (status.includes('pass') || status.includes('ok') || status.includes('verified')) cls = 'badge-green'
  else if (status.includes('fail') || status.includes('error')) cls = 'badge-red'
  return (
    <span className={`badge ${cls}`} title={verification.detail || ''}>
      {verification.status || 'unknown'}
    </span>
  )
}

// Renders a unified diff, colouring added/removed lines when the format allows.
function DiffView({ diff }) {
  const lines = String(diff).split('\n')
  return (
    <pre className="code-block diff-block">
      {lines.map((line, i) => {
        let cls = ''
        if (line.startsWith('+') && !line.startsWith('+++')) cls = 'diff-add'
        else if (line.startsWith('-') && !line.startsWith('---')) cls = 'diff-del'
        else if (line.startsWith('@@')) cls = 'diff-meta'
        return (
          <div key={i} className={`diff-line ${cls}`}>{line || ' '}</div>
        )
      })}
    </pre>
  )
}

// Shared "Suggested fix" subcard used for both the inline autofix and the
// on-demand /api/fix response (they share the same shape).
function SuggestedFix({ fix }) {
  const [copied, setCopied] = useState(false)
  const [showDiff, setShowDiff] = useState(false)

  const copyFix = async () => {
    try {
      await navigator.clipboard.writeText(fix.fixed_code || '')
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch {
      /* clipboard may be unavailable; ignore */
    }
  }

  const isGuidance = fix.kind === 'guidance'
  return (
    <div className="subcard fix-card">
      <h4 className="section-title">
        Suggested fix{' '}
        <span className={`badge ${isGuidance ? 'badge-blue' : 'badge-green'}`}>
          {isGuidance ? 'Guidance' : 'Auto-patch'}
        </span>{' '}
        {fix.verified && <VerificationBadge verification={fix.verified} />}
      </h4>

      {fix.fixed_code && (
        <div className="fix-code">
          <div className="fix-code-head">
            <span className="muted small">{isGuidance ? 'Secure pattern to apply' : 'Patched code'}</span>
            <button className="btn btn-ghost btn-sm" type="button" onClick={copyFix}>
              {copied ? 'Copied!' : 'Copy'}
            </button>
          </div>
          <pre className="code-block">{fix.fixed_code}</pre>
        </div>
      )}

      {fix.explanation && <p className="fix-explanation">{fix.explanation}</p>}

      {fix.notes?.length > 0 && (
        <ul className="signal-list">
          {fix.notes.map((n, i) => (
            <li key={i}>{n}</li>
          ))}
        </ul>
      )}

      {fix.verified?.detail && (
        <p className="muted small">Verification: {fix.verified.detail}</p>
      )}

      {fix.diff && (
        <div className="collapsible">
          <button className="btn btn-ghost btn-sm" type="button" onClick={() => setShowDiff((v) => !v)}>
            {showDiff ? 'Hide' : 'Show'} diff
          </button>
          {showDiff && <DiffView diff={fix.diff} />}
        </div>
      )}
    </div>
  )
}

export default function ScanTab({ cweCatalog }) {
  const [language, setLanguage] = useState('auto')
  const [code, setCode] = useState('')
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [showFix, setShowFix] = useState(false)
  const [detected, setDetected] = useState(null)   // {language, confidence}
  const [dragActive, setDragActive] = useState(false)
  const [genFix, setGenFix] = useState(null)        // result of on-demand /api/fix
  const [fixLoading, setFixLoading] = useState(false)
  const [fixError, setFixError] = useState('')
  const detectTimer = useRef(null)
  const fileInputRef = useRef(null)
  const dragDepth = useRef(0)

  // Live language auto-detection (debounced) while the language is "auto".
  useEffect(() => {
    if (language !== 'auto') { setDetected(null); return }
    if (!code.trim() || code.trim().length < 5) { setDetected(null); return }
    clearTimeout(detectTimer.current)
    detectTimer.current = setTimeout(async () => {
      try {
        const g = await api.detectLanguage(code)
        setDetected(g && g.language ? g : null)
      } catch { /* backend may be offline; ignore */ }
    }, 450)
    return () => clearTimeout(detectTimer.current)
  }, [code, language])

  const loadSample = () => {
    const key = language === 'auto' ? 'python' : language
    setCode(SAMPLES[key] || '')
    setResult(null)
    setError('')
    setGenFix(null)
    setFixError('')
  }

  // Read a File object as text, set the code + language, and clear old results.
  const loadFile = (file) => {
    if (!file) return
    if (file.size > MAX_FILE_BYTES) {
      setError(`"${file.name}" is too large (over 1 MB). Please choose a smaller file.`)
      return
    }
    const reader = new FileReader()
    reader.onload = () => {
      setCode(typeof reader.result === 'string' ? reader.result : '')
      setLanguage(langFromFilename(file.name))
      setResult(null)
      setError('')
      setGenFix(null)
      setFixError('')
    }
    reader.onerror = () => setError(`Could not read "${file.name}".`)
    reader.readAsText(file)
  }

  const onFileInputChange = (e) => {
    const file = e.target.files?.[0]
    loadFile(file)
    // Reset so selecting the same file again still fires onChange.
    e.target.value = ''
  }

  const onDragEnter = (e) => {
    e.preventDefault()
    e.stopPropagation()
    dragDepth.current += 1
    if (e.dataTransfer?.types?.includes('Files')) setDragActive(true)
  }

  const onDragOver = (e) => {
    e.preventDefault()
    e.stopPropagation()
    if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy'
  }

  const onDragLeave = (e) => {
    e.preventDefault()
    e.stopPropagation()
    dragDepth.current -= 1
    if (dragDepth.current <= 0) {
      dragDepth.current = 0
      setDragActive(false)
    }
  }

  const onDrop = (e) => {
    e.preventDefault()
    e.stopPropagation()
    dragDepth.current = 0
    setDragActive(false)
    const file = e.dataTransfer?.files?.[0]
    loadFile(file)
  }

  const analyze = async () => {
    if (!code.trim()) {
      setError('Please enter or load some code first.')
      return
    }
    setLoading(true)
    setError('')
    setResult(null)
    setShowFix(false)
    setGenFix(null)
    setFixError('')
    try {
      const data = await api.detect(code, language)
      setResult(data)
    } catch (e) {
      setError(e.message || 'Analysis failed. Is the backend running?')
    } finally {
      setLoading(false)
    }
  }

  const resolvedLanguage = result?.language || (language !== 'auto' ? language : detected?.language) || 'auto'

  const generateFix = async () => {
    setFixLoading(true)
    setFixError('')
    try {
      const data = await api.fix(code, resolvedLanguage, result?.predicted_cwe)
      setGenFix(data)
    } catch (e) {
      setFixError(e.message || 'Could not generate a fix. Is the backend running?')
    } finally {
      setFixLoading(false)
    }
  }

  const cweInfo = result?.predicted_cwe ? cweCatalog?.[result.predicted_cwe] : null

  const inlineAutofix = result?.remediation?.autofix?.available ? result.remediation.autofix : null
  const activeFix = genFix || inlineAutofix
  const canGenerateFix = result?.is_vulnerable && !activeFix

  return (
    <div className="tab-panel">
      <div
        className={`card dropzone${dragActive ? ' dropzone-active' : ''}`}
        onDragEnter={onDragEnter}
        onDragOver={onDragOver}
        onDragLeave={onDragLeave}
        onDrop={onDrop}
      >
        <div className="scan-controls">
          <label className="field">
            <span className="field-label">Language</span>
            <select value={language} onChange={(e) => setLanguage(e.target.value)}>
              {LANGUAGES.map((l) => (
                <option key={l.value} value={l.value}>{l.label}</option>
              ))}
            </select>
          </label>
          {language === 'auto' && detected && (
            <span className="lang-hint" title="Detected from the code content">
              Detected: <strong>{LANG_LABELS[detected.language] || detected.language}</strong>
              {detected.confidence != null && (
                <span className="muted"> · {pct(detected.confidence)}</span>
              )}
            </span>
          )}
          <button className="btn btn-ghost" onClick={loadSample} type="button">
            Load sample
          </button>
          <button
            className="btn btn-ghost"
            onClick={() => fileInputRef.current?.click()}
            type="button"
          >
            Upload file
          </button>
          <input
            ref={fileInputRef}
            type="file"
            className="visually-hidden"
            onChange={onFileInputChange}
            accept=".py,.pyw,.c,.h,.cpp,.cc,.cxx,.hpp,.hh,.java,.go,.js,.jsx,.mjs,.cjs,.ts,.tsx,.php,.phtml,.rb,.cs,.txt"
          />
          <button className="btn btn-primary" onClick={analyze} disabled={loading} type="button">
            {loading ? (
              <span className="btn-loading"><span className="spinner" /> Analyzing…</span>
            ) : (
              'Analyze'
            )}
          </button>
        </div>

        <div className="code-wrap">
          <textarea
            className="code-input"
            spellCheck={false}
            placeholder="Paste code here, click 'Load sample', or drop a file…"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            rows={16}
          />
          {dragActive && (
            <div className="dropzone-overlay">
              <span>Drop file to load</span>
            </div>
          )}
        </div>

        {error && <p className="error-text">{error}</p>}
      </div>

      {result && (
        <div className="card result-card">
          <div className="result-header">
            <VerdictBadge vulnerable={result.is_vulnerable} />
            <div className="result-score">
              <span className="muted">Score</span>
              <ScoreBar score={result.score} />
            </div>
            <span className="detector-tag">
              {LANG_LABELS[result.language] || result.language}
              {result.language_auto_detected && (
                <span className="muted"> · auto{result.language_confidence != null ? ` ${pct(result.language_confidence)}` : ''}</span>
              )}
            </span>
            <span className="detector-tag">detector: {result.detector || '—'}</span>
          </div>

          <div className="result-grid">
            <div>
              <h4 className="section-title">Predicted CWE</h4>
              {result.predicted_cwe ? (
                <div>
                  <span className="badge badge-blue">{result.predicted_cwe}</span>
                  {result.cwe_confidence != null && (
                    <span className="muted"> · {pct(result.cwe_confidence)} confidence</span>
                  )}
                  {cweInfo?.category && <p className="cwe-category">{cweInfo.category}</p>}
                  {cweInfo?.advice && <p className="muted small">{cweInfo.advice}</p>}
                </div>
              ) : (
                <p className="muted">No CWE predicted</p>
              )}
            </div>

            <div>
              <h4 className="section-title">Signals</h4>
              {result.signals?.length ? (
                <ul className="signal-list">
                  {result.signals.map((s, i) => (
                    <li key={i}>{s}</li>
                  ))}
                </ul>
              ) : (
                <p className="muted">No signals reported</p>
              )}
            </div>
          </div>

          {result.remediation && (
            <div className="subcard">
              <h4 className="section-title">
                Remediation{' '}
                {result.remediation.verification && (
                  <VerificationBadge verification={result.remediation.verification} />
                )}
              </h4>
              {result.remediation.available === false ? (
                <p className="muted">No automated remediation available.</p>
              ) : (
                <>
                  {result.remediation.strategy && (
                    <p><strong>Strategy:</strong> {result.remediation.strategy}</p>
                  )}
                  {result.remediation.suggestion && (
                    <p className="muted">{result.remediation.suggestion}</p>
                  )}
                  {result.remediation.verification?.detail && (
                    <p className="muted small">Verification: {result.remediation.verification.detail}</p>
                  )}
                  {result.remediation.reference_fix && (
                    <div className="collapsible">
                      <button className="btn btn-ghost btn-sm" type="button" onClick={() => setShowFix((v) => !v)}>
                        {showFix ? 'Hide' : 'Show'} reference fix
                      </button>
                      {showFix && <pre className="code-block">{result.remediation.reference_fix}</pre>}
                    </div>
                  )}
                </>
              )}
            </div>
          )}

          {activeFix && <SuggestedFix fix={activeFix} />}

          {canGenerateFix && (
            <div className="fix-actions">
              <button className="btn btn-primary btn-sm" type="button" onClick={generateFix} disabled={fixLoading}>
                {fixLoading ? (
                  <span className="btn-loading"><span className="spinner" /> Generating…</span>
                ) : (
                  'Generate fix'
                )}
              </button>
              {fixError && <p className="error-text">{fixError}</p>}
            </div>
          )}

          {result.match && (
            <div className="subcard">
              <h4 className="section-title">Closest known match</h4>
              <p>
                {result.match.cve_id && <span className="badge badge-blue">{result.match.cve_id}</span>}{' '}
                {result.match.cwe_id && <span className="badge badge-dim">{result.match.cwe_id}</span>}{' '}
                {result.match.similarity != null && (
                  <span className="muted">similarity {pct(result.match.similarity)}</span>
                )}
              </p>
              {result.match.func_name && <p className="muted small">function: {result.match.func_name}</p>}
              {result.match.source && <p className="muted small">source: {result.match.source}</p>}
              {result.match.snippet && <pre className="code-block">{result.match.snippet}</pre>}
            </div>
          )}

          {result.functions?.length > 0 && (
            <div className="subcard">
              <h4 className="section-title">Per-function findings</h4>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Function</th>
                      <th>Lines</th>
                      <th>Verdict</th>
                      <th>Score</th>
                      <th>CWE</th>
                      <th>Signals</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.functions.map((f, i) => (
                      <tr key={i}>
                        <td className="mono">{f.func_name || '—'}</td>
                        <td>{f.start_line}–{f.end_line}</td>
                        <td><VerdictBadge vulnerable={f.is_vulnerable} /></td>
                        <td>{pct(f.score)}</td>
                        <td>{f.predicted_cwe || '—'}</td>
                        <td className="muted small">{(f.signals || []).join(', ') || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
