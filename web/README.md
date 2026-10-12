# VulnGuard Web (MERN)

The React + Express + MongoDB tier of VulnGuard. The Python **FastAPI service
stays the ML brain**; this tier adds the **M**ongoDB (scan history), **E**xpress
gateway, **N**ode runtime, and **R**eact UI.

```
 React (Vite, :5173 dev)  ──/api──►  Express gateway (:5000)  ──►  FastAPI ML (:8000)
                                          │
                                          └──►  MongoDB Atlas  (scan history)
```

## Run it (three terminals)

**1 — ML service** (Python):
```powershell
cd E:\hanzala\vulnguard\backend
..\.venv\Scripts\python.exe -m uvicorn vulnguard.api.main:app --port 8000
```

**2 — Express gateway** (Node):
```powershell
cd E:\hanzala\vulnguard\web\server
npm install
copy .env.example .env      # then paste your MongoDB Atlas URI into .env (optional)
npm start                   # http://localhost:5000
```

**3 — React client** (dev):
```powershell
cd E:\hanzala\vulnguard\web\client
npm install
npm run dev                 # http://localhost:5173  (proxies /api to :5000)
```

## Production (single server)
Build the React app, then the gateway serves it directly at `http://localhost:5000`:
```powershell
cd E:\hanzala\vulnguard\web\client
npm run build               # outputs dist/
cd ..\server
npm start                   # serves the React build + API on :5000
```

## MongoDB Atlas
Scan history is optional. Without `MONGODB_URI` the gateway still proxies all ML
endpoints; only the **History** tab is empty. Add your Atlas connection string to
`web/server/.env` to enable persistence (every `/api/detect` is recorded).
