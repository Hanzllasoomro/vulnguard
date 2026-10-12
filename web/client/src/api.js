// Central API helper. Always uses relative /api/... paths so that the Vite
// dev proxy (dev) or the Express server (production) can route requests.
// Never hardcode an absolute backend URL here.

const BASE = '/api'

async function request(path, options = {}) {
  const res = await fetch(`${BASE}${path}`, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  })
  if (!res.ok) {
    let detail = ''
    try {
      const body = await res.json()
      detail = body?.error || body?.message || ''
    } catch {
      /* ignore non-json error bodies */
    }
    throw new Error(detail || `Request failed (${res.status})`)
  }
  return res.json()
}

export const api = {
  health: () => request('/health'),

  detect: (code, language) =>
    request('/detect', {
      method: 'POST',
      body: JSON.stringify({ code, language }),
    }),

  match: (code, language, top_k = 5) =>
    request('/match', {
      method: 'POST',
      body: JSON.stringify({ code, language, top_k }),
    }),

  fix: (code, language, cwe) =>
    request('/fix', {
      method: 'POST',
      body: JSON.stringify({ code, language, cwe }),
    }),

  detectLanguage: (code) =>
    request('/detect-language', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),

  scanGithub: (repo_url, max_files = 150) =>
    request('/scan-github', {
      method: 'POST',
      body: JSON.stringify({ repo_url, max_files }),
    }),

  stats: () => request('/stats'),

  analytics: () => request('/analytics'),

  cweCatalog: () => request('/cwe-catalog'),

  history: (limit = 25) => request(`/history?limit=${encodeURIComponent(limit)}`),
}

export default api
