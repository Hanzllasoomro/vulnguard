import { IngestIcon, ParseIcon, DetectIcon, VerifyIcon, ArrowRightIcon } from './Icons.jsx'

const STEPS = [
  {
    Icon: IngestIcon,
    title: 'Ingest data',
    body: 'Real CVE fixes from OSV, GitHub advisories and CVEfixes are collected into a labelled corpus.',
  },
  {
    Icon: ParseIcon,
    title: 'Parse & features',
    body: 'Source is parsed with tree-sitter into functions, then turned into features the model can read.',
  },
  {
    Icon: DetectIcon,
    title: 'Detect (ML + rules)',
    body: 'The hybrid detector scores each function and predicts a CWE class for anything it flags.',
  },
  {
    Icon: VerifyIcon,
    title: 'Match & verify',
    body: 'Findings are matched to known CVEs and remediation is verified in a sandbox before it is shown.',
  },
]

export default function HowItWorks() {
  return (
    <section className="section section-alt" id="how">
      <div className="section-inner">
        <div className="section-head">
          <h2 className="section-eyebrow">How it works</h2>
          <p className="section-title-lg">A four-stage detection pipeline</p>
          <p className="section-lead">From raw vulnerability data to a verified fix, each stage feeds the next.</p>
        </div>
        <ol className="pipeline-flow">
          {STEPS.map(({ Icon, title, body }, i) => (
            <li className="pipeline-node reveal-on-scroll" key={title}>
              <div className="pipeline-card">
                <span className="pipeline-step">Step {i + 1}</span>
                <span className="pipeline-icon">
                  <Icon width={24} height={24} />
                </span>
                <h3 className="pipeline-name">{title}</h3>
                <p className="pipeline-copy">{body}</p>
              </div>
              {i < STEPS.length - 1 && (
                <span className="pipeline-connector" aria-hidden="true">
                  <ArrowRightIcon width={20} height={20} />
                </span>
              )}
            </li>
          ))}
        </ol>
      </div>
    </section>
  )
}
