// Top-bar health indicator: colored dot + backend status + sample count.
export default function HealthBadge({ health, error }) {
  const online = !error && !!health
  const dotClass = online ? 'dot dot-green' : 'dot dot-red'

  let text
  if (online) {
    const total = health?.dataset?.total
    const modelReady = health?.model_ready
    text = `Online · ${modelReady ? 'model ready' : 'model loading'}${
      total != null ? ` · ${total} samples` : ''
    }`
  } else {
    text = 'Backend offline'
  }

  return (
    <div className="health-badge" title={online ? `v${health?.version ?? '?'}` : 'Cannot reach /api/health'}>
      <span className={dotClass} />
      <span className="health-text">{text}</span>
    </div>
  )
}
