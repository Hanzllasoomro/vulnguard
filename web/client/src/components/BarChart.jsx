// Simple dependency-free bar chart rendered with divs.
// Accepts a data object { label: value } or an array of [label, value].

function toEntries(data) {
  if (!data) return []
  if (Array.isArray(data)) return data
  return Object.entries(data)
}

export default function BarChart({ title, data, color = '#4f9cf9', emptyText = 'No data' }) {
  const entries = toEntries(data).sort((a, b) => b[1] - a[1])
  const max = entries.reduce((m, [, v]) => Math.max(m, v), 0) || 1

  return (
    <div className="card barchart">
      {title && <h3 className="card-title">{title}</h3>}
      {entries.length === 0 ? (
        <p className="muted">{emptyText}</p>
      ) : (
        <div className="bar-rows">
          {entries.map(([label, value]) => (
            <div className="bar-row" key={label}>
              <span className="bar-label" title={label}>{label}</span>
              <div className="bar-track">
                <div
                  className="bar-fill"
                  style={{ width: `${(value / max) * 100}%`, background: color }}
                />
              </div>
              <span className="bar-value">{value}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
