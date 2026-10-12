import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import Landing from './pages/Landing.jsx'
import AppShell from './pages/AppShell.jsx'

// Two routes:
//   /      → marketing landing page
//   /app   → the scanner dashboard (5 tabs)
// The Express server serves index.html for non-/api routes, so BrowserRouter
// works in production. All API calls stay relative (see src/api.js).
export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Landing />} />
        <Route path="/app" element={<AppShell />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  )
}
