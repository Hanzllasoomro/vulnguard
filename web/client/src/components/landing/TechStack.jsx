const TECH = [
  'React',
  'Express',
  'MongoDB',
  'FastAPI',
  'scikit-learn',
  'tree-sitter',
  'PyTorch-ready',
]

export default function TechStack() {
  return (
    <section className="section" id="tech">
      <div className="section-inner">
        <div className="section-head">
          <h2 className="section-eyebrow">Tech stack</h2>
          <p className="section-title-lg">Built on a proven, portable stack</p>
        </div>
        <div className="tech-strip">
          {TECH.map((t) => (
            <span className="tech-chip" key={t}>
              {t}
            </span>
          ))}
        </div>
      </div>
    </section>
  )
}
