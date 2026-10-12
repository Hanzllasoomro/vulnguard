import { Link } from 'react-router-dom'
import { ArrowRightIcon } from './Icons.jsx'

export default function CTABand() {
  return (
    <section className="cta-band">
      <div className="cta-inner reveal-on-scroll">
        <h2 className="cta-title">Ready to scan your code?</h2>
        <p className="cta-sub">
          Paste a snippet or load a sample and get a verdict, CWE class and verified fix in seconds.
        </p>
        <Link to="/app" className="btn btn-primary btn-lg">
          Launch Scanner <ArrowRightIcon width={18} height={18} />
        </Link>
      </div>
    </section>
  )
}
