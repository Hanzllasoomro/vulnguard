import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { ShieldIcon, MenuIcon, CloseIcon } from './Icons.jsx'

const LINKS = [
  { href: '#features', label: 'Features' },
  { href: '#how', label: 'How it works' },
  { href: '#metrics', label: 'Metrics' },
  { href: '#tech', label: 'Tech' },
]

export default function Navbar() {
  const [open, setOpen] = useState(false)
  const [scrolled, setScrolled] = useState(false)

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 8)
    onScroll()
    window.addEventListener('scroll', onScroll, { passive: true })
    return () => window.removeEventListener('scroll', onScroll)
  }, [])

  // Lock body scroll while the mobile menu is open.
  useEffect(() => {
    document.body.style.overflow = open ? 'hidden' : ''
    return () => {
      document.body.style.overflow = ''
    }
  }, [open])

  return (
    <header className={`nav ${scrolled ? 'nav-scrolled' : ''}`}>
      <div className="nav-inner">
        <Link to="/" className="nav-brand" onClick={() => setOpen(false)}>
          <span className="nav-logo">
            <ShieldIcon width={20} height={20} />
          </span>
          <span className="nav-wordmark">VulnGuard</span>
        </Link>

        <nav className="nav-links" aria-label="Primary">
          {LINKS.map((l) => (
            <a key={l.href} href={l.href} className="nav-link">
              {l.label}
            </a>
          ))}
        </nav>

        <div className="nav-actions">
          <Link to="/app" className="btn btn-primary btn-nav">
            Launch Scanner
          </Link>
          <button
            type="button"
            className="nav-burger"
            aria-label={open ? 'Close menu' : 'Open menu'}
            aria-expanded={open}
            onClick={() => setOpen((v) => !v)}
          >
            {open ? <CloseIcon /> : <MenuIcon />}
          </button>
        </div>
      </div>

      {open && (
        <div className="nav-mobile" onClick={() => setOpen(false)}>
          <nav className="nav-mobile-links" aria-label="Mobile" onClick={(e) => e.stopPropagation()}>
            {LINKS.map((l) => (
              <a key={l.href} href={l.href} className="nav-mobile-link" onClick={() => setOpen(false)}>
                {l.label}
              </a>
            ))}
            <Link to="/app" className="btn btn-primary btn-block" onClick={() => setOpen(false)}>
              Launch Scanner
            </Link>
          </nav>
        </div>
      )}
    </header>
  )
}
