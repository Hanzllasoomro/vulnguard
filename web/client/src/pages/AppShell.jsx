import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import api from '../api.js'
import HealthBadge from '../components/HealthBadge.jsx'
import ScanTab from '../components/ScanTab.jsx'
import RepoScanTab from '../components/RepoScanTab.jsx'
import AnalyticsTab from '../components/AnalyticsTab.jsx'
import ModelTab from '../components/ModelTab.jsx'
import HistoryTab from '../components/HistoryTab.jsx'
import AboutTab from '../components/AboutTab.jsx'
import { ShieldIcon } from '../components/landing/Icons.jsx'

const TABS = [
  { id: 'scan', label: 'Scan' },
  { id: 'repo', label: 'Repo Scan' },
  { id: 'analytics', label: 'Analytics' },
  { id: 'model', label: 'Model & Data' },
  { id: 'history', label: 'History' },
  { id: 'about', label: 'About' },
]

const HEALTH_INTERVAL_MS = 15000

export default function AppShell() {
  const [tab, setTab] = useState('scan')
  const [health, setHealth] = useState(null)
  const [healthError, setHealthError] = useState('')
  const [cweCatalog, setCweCatalog] = useState({})

  useEffect(() => {
    document.title = 'VulnGuard Scanner'
  }, [])

  // Poll /api/health every 15s to keep the indicator fresh.
  useEffect(() => {
    let active = true
    const poll = async () => {
      try {
        const h = await api.health()
        if (active) {
          setHealth(h)
          setHealthError('')
        }
      } catch (e) {
        if (active) {
          setHealth(null)
          setHealthError(e.message || 'offline')
        }
      }
    }
    poll()
    const id = setInterval(poll, HEALTH_INTERVAL_MS)
    return () => {
      active = false
      clearInterval(id)
    }
  }, [])

  // Load the CWE catalog once (used by Scan and Model tabs).
  useEffect(() => {
    let active = true
    api
      .cweCatalog()
      .then((c) => active && setCweCatalog(c || {}))
      .catch(() => active && setCweCatalog({}))
    return () => {
      active = false
    }
  }, [])

  return (
    <div className="app">
      <header className="app-header">
        <div className="app-header-inner">
          <Link to="/" className="app-brand" aria-label="Back to VulnGuard home">
            <span className="app-logo">
              <ShieldIcon width={18} height={18} />
            </span>
            <span className="app-wordmark">VulnGuard</span>
            <span className="app-sub">Scanner</span>
          </Link>
          <HealthBadge health={health} error={healthError} />
        </div>
      </header>

      <div className="app-body">
        {healthError && (
          <div className="offline-banner">
            Backend is unreachable at <code>/api</code>. Start the Express gateway on port 5000. Retrying every 15s…
          </div>
        )}

        <nav className="tabs" aria-label="Scanner sections">
          {TABS.map((t) => (
            <button
              key={t.id}
              className={`tab-btn ${tab === t.id ? 'active' : ''}`}
              onClick={() => setTab(t.id)}
              type="button"
            >
              {t.label}
            </button>
          ))}
        </nav>

        <main className="content">
          {tab === 'scan' && <ScanTab cweCatalog={cweCatalog} />}
          {tab === 'repo' && <RepoScanTab />}
          {tab === 'analytics' && <AnalyticsTab />}
          {tab === 'model' && <ModelTab cweCatalog={cweCatalog} />}
          {tab === 'history' && <HistoryTab />}
          {tab === 'about' && <AboutTab />}
        </main>

        <footer className="footer">
          <span className="muted small">VulnGuard · FYP · React + Express + MongoDB + FastAPI</span>
        </footer>
      </div>
    </div>
  )
}
