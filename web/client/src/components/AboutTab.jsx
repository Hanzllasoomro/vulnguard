const STAGES = [
  { title: 'Data', desc: 'Curated vulnerable/safe corpus + CVE/CWE references' },
  { title: 'Features', desc: 'Function extraction & code embeddings' },
  { title: 'Detect', desc: 'ML classifier + heuristic signals → CWE prediction' },
  { title: 'Verify', desc: 'Nearest-CVE match & remediation verification' },
]

export default function AboutTab() {
  return (
    <div className="tab-panel">
      <div className="card">
        <h3 className="card-title">About VulnGuard</h3>
        <p>
          VulnGuard is a <strong>MERN</strong> implementation of the FYP proposal — a
          MongoDB + Express + React + Node.js stack. The React single-page app (this UI)
          talks to an Express gateway, which persists scan history to MongoDB and proxies
          machine-learning requests to the Python <strong>FastAPI</strong> service that is
          retained as the ML microservice.
        </p>
        <p className="muted">
          The original Python/FastAPI detector remains the analytical core; the MERN tier
          adds a persistent, web-native experience on top of it, with scan history as the
          new database-backed feature.
        </p>
      </div>

      <div className="card">
        <h3 className="card-title">Detection pipeline</h3>
        <div className="pipeline">
          {STAGES.map((s, i) => (
            <div className="pipeline-stage-wrap" key={s.title}>
              <div className="pipeline-stage">
                <div className="pipeline-num">{i + 1}</div>
                <div className="pipeline-title">{s.title}</div>
                <div className="pipeline-desc">{s.desc}</div>
              </div>
              {i < STAGES.length - 1 && <div className="pipeline-arrow">→</div>}
            </div>
          ))}
        </div>
      </div>

      <div className="card">
        <h3 className="card-title">Architecture</h3>
        <ul className="arch-list">
          <li><strong>React (Vite)</strong> — this dashboard, served in production from Express.</li>
          <li><strong>Express (Node.js)</strong> — API gateway at <code>/api</code>, MongoDB persistence.</li>
          <li><strong>MongoDB</strong> — stores scan history.</li>
          <li><strong>FastAPI (Python)</strong> — ML microservice for detection, matching and remediation.</li>
        </ul>
      </div>
    </div>
  )
}
