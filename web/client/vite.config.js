import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Vite config for the VulnGuard client.
// In dev, requests to /api are proxied to the Express gateway on :5000.
// Components must always call relative /api/... paths (never absolute URLs).
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://localhost:5000',
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: 'dist',
  },
})
