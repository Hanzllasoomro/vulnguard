import {
  LayersIcon,
  BrainIcon,
  MatchIcon,
  VerifyIcon,
  DatabaseIcon,
  StackIcon,
} from './Icons.jsx'

const FEATURES = [
  {
    Icon: LayersIcon,
    title: 'Multi-language coverage',
    body: 'Analyzes C, C++, Java and Python from a single interface, with per-function findings for each source file.',
  },
  {
    Icon: BrainIcon,
    title: 'Hybrid ML + rules',
    body: 'A machine-learning classifier works alongside high-precision heuristic rules, combining recall with low false positives.',
  },
  {
    Icon: MatchIcon,
    title: 'Known-CVE matching',
    body: 'Flagged code is compared against a corpus of real CVEs to surface the closest known vulnerability and its identifier.',
  },
  {
    Icon: VerifyIcon,
    title: 'Verified remediation',
    body: 'Suggested fixes are gated through a sandbox check, so remediation is verified rather than blindly proposed.',
  },
  {
    Icon: DatabaseIcon,
    title: 'Trained on real CVE fixes',
    body: 'The model learns from real-world vulnerability fixes drawn from OSV, GitHub advisories and the CVEfixes dataset.',
  },
  {
    Icon: StackIcon,
    title: 'MERN + FastAPI',
    body: 'A React front end and Express/MongoDB gateway sit in front of a Python FastAPI microservice that runs the models.',
  },
]

export default function Features() {
  return (
    <section className="section" id="features">
      <div className="section-inner">
        <div className="section-head">
          <h2 className="section-eyebrow">Features</h2>
          <p className="section-title-lg">Everything the proposal set out to build</p>
          <p className="section-lead">
            A focused set of capabilities for finding, explaining and fixing insecure code — honest about
            being a prototype, but complete end to end.
          </p>
        </div>
        <div className="feature-grid">
          {FEATURES.map(({ Icon, title, body }) => (
            <article className="feature-card reveal-on-scroll" key={title}>
              <span className="feature-icon">
                <Icon width={22} height={22} />
              </span>
              <h3 className="feature-title">{title}</h3>
              <p className="feature-body">{body}</p>
            </article>
          ))}
        </div>
      </div>
    </section>
  )
}
