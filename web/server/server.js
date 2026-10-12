// VulnGuard MERN gateway.
// Express/Node sits in front of the Python FastAPI ML service, proxies the ML
// endpoints, persists every scan to MongoDB (Atlas), and serves the React build.
// The Python service stays the ML brain; this tier adds the M+E+N of MERN.

import express from "express";
import cors from "cors";
import morgan from "morgan";
import dotenv from "dotenv";
import { MongoClient } from "mongodb";
import { fileURLToPath } from "url";
import path from "path";

dotenv.config();

const PORT = process.env.PORT || 5000;
const FASTAPI_URL = (process.env.FASTAPI_URL || "http://127.0.0.1:8000").replace(/\/$/, "");
const MONGODB_URI = process.env.MONGODB_URI || "";
const MONGODB_DB = process.env.MONGODB_DB || "vulnguard";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLIENT_DIST = path.resolve(__dirname, "../client/dist");

// ── MongoDB (optional — runs fine without it) ───────────────────────────
let scans = null;
async function initMongo() {
  if (!MONGODB_URI) {
    console.warn("[gateway] MONGODB_URI not set — scan history disabled. " +
      "Copy .env.example to .env and add your Atlas connection string.");
    return;
  }
  try {
    const client = new MongoClient(MONGODB_URI, { serverSelectionTimeoutMS: 8000 });
    await client.connect();
    await client.db(MONGODB_DB).command({ ping: 1 });
    scans = client.db(MONGODB_DB).collection("scans");
    await scans.createIndex({ createdAt: -1 });
    console.log(`[gateway] MongoDB connected (db=${MONGODB_DB}).`);
  } catch (e) {
    console.error("[gateway] MongoDB connection failed:", e.message,
      "— continuing without persistence.");
    scans = null;
  }
}

// ── FastAPI proxy helper ────────────────────────────────────────────────
async function callFastAPI(pathname, { method = "GET", body } = {}) {
  const res = await fetch(FASTAPI_URL + pathname, {
    method,
    headers: { "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data;
  try { data = text ? JSON.parse(text) : {}; } catch { data = { detail: text }; }
  return { status: res.status, data };
}

function mlError(res, e) {
  console.error("[gateway] ML service error:", e.message);
  res.status(502).json({
    detail: "ML service unavailable. Start it with: " +
      "python -m uvicorn vulnguard.api.main:app --port 8000",
  });
}

// ── App ─────────────────────────────────────────────────────────────────
const app = express();
app.use(cors());
app.use(express.json({ limit: "2mb" }));
app.use(morgan("dev"));

// Health — merges ML health with gateway/Mongo status.
app.get("/api/health", async (_req, res) => {
  try {
    const { data } = await callFastAPI("/api/health");
    res.json({ ...data, gateway: "ok", mongo: scans ? "connected" : "disabled" });
  } catch (e) { mlError(res, e); }
});

// Detect — proxy to ML, then persist the scan to MongoDB.
app.post("/api/detect", async (req, res) => {
  try {
    const { status, data } = await callFastAPI("/api/detect", { method: "POST", body: req.body });
    if (status === 200 && scans) {
      scans.insertOne({
        createdAt: new Date(),
        language: data.language,
        is_vulnerable: data.is_vulnerable,
        score: data.score,
        predicted_cwe: data.predicted_cwe,
        matched_cve: data.match ? data.match.cve_id : null,
        detector: data.detector,
        code: (req.body.code || "").slice(0, 20000),
      }).catch((e) => console.error("[gateway] scan persist failed:", e.message));
    }
    res.status(status).json(data);
  } catch (e) { mlError(res, e); }
});

// Simple proxies.
for (const [route, upstream] of [
  ["/api/match", "/api/match"],
  ["/api/detect-language", "/api/detect-language"],
  ["/api/fix", "/api/fix"],
  ["/api/scan-github", "/api/scan-github"],
]) {
  app.post(route, async (req, res) => {
    try { const { status, data } = await callFastAPI(upstream, { method: "POST", body: req.body }); res.status(status).json(data); }
    catch (e) { mlError(res, e); }
  });
}
for (const route of ["/api/stats", "/api/analytics", "/api/cwe-catalog"]) {
  app.get(route, async (_req, res) => {
    try { const { status, data } = await callFastAPI(route); res.status(status).json(data); }
    catch (e) { mlError(res, e); }
  });
}

// History — MongoDB-backed (the MERN-native feature).
app.get("/api/history", async (req, res) => {
  const limit = Math.min(parseInt(req.query.limit) || 25, 200);
  if (!scans) return res.json([]);
  try {
    const rows = await scans.find({}, {
      projection: { code: 0 },
    }).sort({ createdAt: -1 }).limit(limit).toArray();
    res.json(rows.map((r) => ({
      _id: String(r._id), time: r.createdAt, language: r.language,
      is_vulnerable: r.is_vulnerable, score: r.score,
      predicted_cwe: r.predicted_cwe, matched_cve: r.matched_cve,
    })));
  } catch (e) {
    console.error("[gateway] history read failed:", e.message);
    res.json([]);
  }
});

// Serve the React build in production (if built).
import fs from "fs";
if (fs.existsSync(CLIENT_DIST)) {
  app.use(express.static(CLIENT_DIST));
  app.get(/^(?!\/api).*/, (_req, res) => res.sendFile(path.join(CLIENT_DIST, "index.html")));
  console.log(`[gateway] serving React build from ${CLIENT_DIST}`);
} else {
  app.get("/", (_req, res) => res.send(
    "VulnGuard gateway running. Build the React client (npm run build in web/client) " +
    "or run it in dev with npm run dev."));
}

initMongo().finally(() => {
  app.listen(PORT, () => {
    console.log(`[gateway] VulnGuard gateway on http://localhost:${PORT} -> ML ${FASTAPI_URL}`);
  });
});
