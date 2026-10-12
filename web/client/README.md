# VulnGuard — Web Client (React + Vite)

The React tier of the VulnGuard MERN stack. This single-page app is the dashboard for
vulnerability detection; it talks to the Express gateway over the `/api` path prefix.

## Stack

- **React 18** + **Vite 5** (JavaScript)
- Talks to **Express** (Node.js) on port `5000` via `/api`
- Express persists scan history to **MongoDB** and proxies ML requests to the Python
  **FastAPI** microservice.

## Prerequisites

- Node.js 24 and npm

## Install

```bash
npm install
```

## Develop

```bash
npm run dev
```

- Starts the Vite dev server on **http://localhost:5173**.
- All `/api/*` requests are proxied to the Express gateway on **http://localhost:5000**
  (see `vite.config.js`). Make sure the Express server is running for live data.
- Components only ever call relative `/api/...` paths — no backend URL is hardcoded.

## Build

```bash
npm run build
```

- Produces a static production bundle in **`dist/`**.
- In production, the Express server serves this `dist/` folder and handles `/api` itself,
  so no proxy is needed.

## Preview the production build

```bash
npm run preview
```

## Project structure

```
web/client/
├── index.html            # Vite entry, mounts #root
├── vite.config.js        # React plugin + /api -> :5000 dev proxy
├── package.json
├── src/
│   ├── main.jsx          # ReactDOM createRoot
│   ├── App.jsx           # Top bar, tabs, health polling, CWE catalog
│   ├── api.js            # fetch helper — all relative /api calls
│   ├── samples.js        # vulnerable code samples per language
│   ├── styles.css        # dark theme
│   └── components/
│       ├── HealthBadge.jsx
│       ├── BarChart.jsx      # div-based bars (no chart library)
│       ├── ScanTab.jsx       # detect + verdict/score/CWE/remediation/match/functions
│       ├── AnalyticsTab.jsx  # bar charts + recent detections
│       ├── ModelTab.jsx      # metrics, confusion matrix, CWE knowledge base
│       ├── HistoryTab.jsx    # MongoDB-backed scan history (empty-state safe)
│       └── AboutTab.jsx      # MERN description + pipeline diagram
```

## API endpoints consumed

| Method | Path                | Purpose                              |
|--------|---------------------|--------------------------------------|
| GET    | `/api/health`       | status + dataset counts (polled 15s) |
| POST   | `/api/detect`       | analyze a code snippet               |
| POST   | `/api/match`        | nearest known CVE matches            |
| GET    | `/api/stats`        | model metrics + confusion matrix     |
| GET    | `/api/analytics`    | distributions + recent detections    |
| GET    | `/api/cwe-catalog`  | CWE knowledge base                   |
| GET    | `/api/history`      | MongoDB scan history (new feature)   |

The health indicator polls `/api/health` every 15 seconds and shows a red dot with a
friendly banner when the backend is unreachable.
