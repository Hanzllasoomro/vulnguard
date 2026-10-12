import { Link } from 'react-router-dom'
import { ArrowRightIcon } from './Icons.jsx'

// Scrolls smoothly to a section, respecting reduced-motion preferences.
function scrollToId(e, id) {
  e.preventDefault()
  const el = document.getElementById(id)
  if (!el) return
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches
  el.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' })
}

export default function Hero() {
  return (
    <section className="hero" id="top">
      <div className="hero-bg" aria-hidden="true" />
      <div className="hero-inner">
        <div className="hero-copy reveal">
          <span className="hero-eyebrow">
            <span className="hero-eyebrow-dot" /> AI + rule-based detection engine
          </span>
          <h1 className="hero-title">
            Catch vulnerabilities <span className="hero-grad">before they ship</span>
          </h1>
          <p className="hero-sub">
            VulnGuard is a multi-language vulnerability detection and verified-remediation engine.
            It pairs a machine-learning classifier with high-precision rules to flag insecure code
            across C, C++, Java and Python — then matches known CVEs and gates every fix through a
            sandbox check.
          </p>
          <div className="hero-cta">
            <Link to="/app" className="btn btn-primary btn-lg">
              Launch Scanner <ArrowRightIcon width={18} height={18} />
            </Link>
            <a href="#metrics" className="btn btn-outline btn-lg" onClick={(e) => scrollToId(e, 'metrics')}>
              View metrics
            </a>
          </div>
          <p className="hero-note">FYP prototype · implements the project proposal · no sign-up required</p>
        </div>

        <div className="hero-visual reveal reveal-delay">
          <ScanMock />
        </div>
      </div>
    </section>
  )
}

// A stylised, purely decorative "scan result" panel built from SVG + markup.
function ScanMock() {
  return (
    <div className="scanmock" role="img" aria-label="Illustration of a VulnGuard scan result">
      <div className="scanmock-header">
        <span className="scanmock-dots" aria-hidden="true">
          <i /><i /><i />
        </span>
        <span className="scanmock-file">auth.py</span>
        <span className="scanmock-badge scanmock-badge-danger">Vulnerable</span>
      </div>
      <div className="scanmock-body">
        <div className="scanmock-code">
          <div className="scanmock-line">def get_user(db, name):</div>
          <div className="scanmock-line scanmock-flag">{'  q = "SELECT * FROM users " \\'}</div>
          <div className="scanmock-line scanmock-flag">{'      "WHERE name = \'" + name + "\'"'}</div>
          <div className="scanmock-line">  return db.execute(q)</div>
        </div>
        <div className="scanmock-meta">
          <div className="scanmock-chip scanmock-chip-cwe">CWE-89 · SQL Injection</div>
          <div className="scanmock-score">
            <span>Risk</span>
            <span className="scanmock-track"><span className="scanmock-fill" /></span>
            <span className="scanmock-pct">92%</span>
          </div>
        </div>
        <div className="scanmock-fix">
          <span className="scanmock-fix-check" aria-hidden="true">✓</span>
          Verified fix: parameterized query · sandbox passed
        </div>
      </div>
      <svg className="scanmock-orbit" viewBox="0 0 400 400" aria-hidden="true">
        <defs>
          <linearGradient id="vg-orbit" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0" stopColor="var(--accent)" />
            <stop offset="1" stopColor="var(--accent-2)" />
          </linearGradient>
        </defs>
        <circle cx="200" cy="200" r="150" stroke="url(#vg-orbit)" strokeWidth="1" fill="none" opacity="0.35" />
        <circle cx="200" cy="200" r="110" stroke="url(#vg-orbit)" strokeWidth="1" fill="none" opacity="0.25" />
      </svg>
    </div>
  )
}
