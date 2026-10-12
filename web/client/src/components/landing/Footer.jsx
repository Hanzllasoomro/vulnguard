import { Link } from 'react-router-dom'
import { ShieldIcon } from './Icons.jsx'

const COLUMNS = [
  {
    heading: 'Product',
    links: [
      { href: '#features', label: 'Features' },
      { href: '#how', label: 'How it works' },
      { href: '#metrics', label: 'Metrics' },
    ],
  },
  {
    heading: 'Project',
    links: [
      { href: '#tech', label: 'Tech stack' },
      { href: '#top', label: 'Overview' },
    ],
  },
]

export default function Footer() {
  return (
    <footer className="footer-landing">
      <div className="footer-inner">
        <div className="footer-brand">
          <Link to="/" className="nav-brand">
            <span className="nav-logo">
              <ShieldIcon width={20} height={20} />
            </span>
            <span className="nav-wordmark">VulnGuard</span>
          </Link>
          <p className="footer-blurb">
            An FYP prototype that implements the project proposal: an AI plus rule-based, multi-language
            vulnerability detection and verified-remediation engine.
          </p>
          <Link to="/app" className="btn btn-outline btn-sm">
            Launch Scanner
          </Link>
        </div>

        <div className="footer-cols">
          {COLUMNS.map((col) => (
            <div className="footer-col" key={col.heading}>
              <h3 className="footer-heading">{col.heading}</h3>
              <ul className="footer-list">
                {col.links.map((l) => (
                  <li key={l.label}>
                    <a href={l.href} className="footer-link">
                      {l.label}
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </div>

      <div className="footer-base">
        <span className="muted small">VulnGuard · FYP prototype</span>
        <span className="muted small">React · Express · MongoDB · FastAPI</span>
      </div>
    </footer>
  )
}
