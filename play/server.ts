// Local play surface for agng2-cloud-bridge. Exercises the bridge's real config
// parser, poll backoff, wake signal and process lock over localhost HTTP.
// The bridge stays disabled: nothing here contacts a cloud endpoint or reads keys.
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { mkdtemp, chmod } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { parseCloudBridgeConfig } from "../src/config.js";
import { createPollBackoff } from "../src/polling.js";
import { acquireProcessLock, type ProcessLock } from "../src/process-lock.js";
import { createBridgeWakeSignal } from "../src/wake-signal.js";

const PORT = Number(process.env.PLAY_PORT ?? 8782);
const runtimeDir = await mkdtemp(join(tmpdir(), "agng2-bridge-play-"));
await chmod(runtimeDir, 0o700);
const lockFile = join(runtimeDir, "run", "cloud-bridge.lock");
const exportDir = join(runtimeDir, "owner-exports");
let lock: ProcessLock | undefined;

const PRESETS: Record<string, NodeJS.ProcessEnv> = {
  disabled: { CLOUD_BRIDGE_ENABLED: "false" },
  enabled_missing_endpoint: { CLOUD_BRIDGE_ENABLED: "true" },
  enabled_complete: {
    CLOUD_BRIDGE_ENABLED: "true",
    CLOUD_BRIDGE_ENDPOINT: "https://bridge.example.invalid/v1",
    CLOUD_BRIDGE_DOWNLOAD_ORIGIN: "https://download.example.invalid",
    CLOUD_BRIDGE_DEVICE_ID: "7f0c4b8e-3d1a-4c2b-9e5f-1a2b3c4d5e6f",
    CLOUD_BRIDGE_OWNER_TENANT_ID: "0b6e2c1d-4f3a-4b5c-8d7e-9f0a1b2c3d4e",
  },
};

async function readBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  const raw = Buffer.concat(chunks).toString("utf8");
  return raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
}

function send(res: ServerResponse, code: number, body: unknown, type = "application/json"): void {
  res.writeHead(code, { "content-type": `${type}; charset=utf-8`, "cache-control": "no-store" });
  res.end(type === "application/json" ? JSON.stringify(body) : String(body));
}

const PAGE_HTML = `<!doctype html><html><head><title>agng2-cloud-bridge play</title></head><body><main>
<h1>agng2-cloud-bridge play surface</h1><p>The bridge stays disabled. Try its config, backoff, wake and lock locally.</p>
<button data-p="/api/config" data-b='{"preset":"disabled"}'>Parse disabled config</button>
<button data-p="/api/backoff" data-b='{"events":["work","idle","idle","idle","idle","idle","fail"]}'>Backoff</button>
<button data-p="/api/wake" data-b='{}'>Wake</button><button data-p="/api/lock/acquire" data-b='{}'>Lock</button>
<button data-p="/api/lock/release" data-b='{}'>Release</button><pre id="o"></pre>
<script>document.querySelectorAll('button').forEach(b=>b.onclick=async()=>{const r=await fetch(b.dataset.p,{method:'POST',headers:{'content-type':'application/json'},body:b.dataset.b});document.getElementById('o').textContent=JSON.stringify(await r.json(),null,1)})</script>
</main></body></html>`;

createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    if (req.method === "GET" && url.pathname === "/") return send(res, 200, PAGE_HTML, "text/html");
    if (req.method === "GET" && url.pathname === "/api/state") return send(res, 200, { lockHeld: Boolean(lock), bridgeEnabled: false });
    if (req.method !== "POST") return send(res, 404, { error: "not found" });
    const b = await readBody(req);
    if (url.pathname === "/api/config") {
      const preset = String(b.preset ?? "disabled");
      const env = { ...PRESETS[preset], CLOUD_BRIDGE_LOCK_FILE: lockFile, CLOUD_BRIDGE_OWNER_EXPORT_DIR: exportDir };
      if (!PRESETS[preset]) return send(res, 400, { error: "unknown preset" });
      try {
        const c = parseCloudBridgeConfig(env);
        return send(res, 200, { ok: true, accepted: true, enabled: c.enabled, activePollMs: c.activePollMs,
          idlePollMs: c.idlePollMs, maxBackoffMs: c.maxBackoffMs, batchSize: c.batchSize });
      } catch (error) {
        return send(res, 200, { ok: true, accepted: false, rejection: error instanceof Error ? error.message : "rejected" });
      }
    }
    if (url.pathname === "/api/backoff") {
      const events = Array.isArray(b.events) ? b.events.map(String) : [];
      let r = 0; const backoff = createPollBackoff({ activeMs: 5_000, idleMs: 60_000, maximumMs: 900_000, random: () => (r = (r + 0.37) % 1) });
      const delays = events.map((e) => (e === "fail" ? backoff.failure() : backoff.success(e === "work")));
      return send(res, 200, { ok: true, delays, withinMax: delays.every((d) => d <= 900_000 * 1.15) });
    }
    if (url.pathname === "/api/wake") {
      const wake = createBridgeWakeSignal(); const abort = new AbortController();
      const t0 = Date.now(); const waiting = wake.wait(30_000, abort.signal);
      setTimeout(() => wake.requestWake(), 50);
      await waiting;
      const ms = Date.now() - t0;
      return send(res, 200, { ok: ms < 5_000, wokeEarly: ms < 5_000, waitedMs: ms });
    }
    if (url.pathname === "/api/lock/acquire") {
      if (lock) {
        try { await acquireProcessLock(lockFile); return send(res, 200, { ok: false, secondInstanceRefused: false }); }
        catch { return send(res, 200, { ok: true, alreadyHeld: true, secondInstanceRefused: true }); }
      }
      lock = await acquireProcessLock(lockFile);
      return send(res, 200, { ok: true, acquired: true });
    }
    if (url.pathname === "/api/lock/release") {
      if (!lock) return send(res, 200, { ok: true, released: false, note: "no lock held" });
      await lock.release(); lock = undefined;
      return send(res, 200, { ok: true, released: true });
    }
    return send(res, 404, { error: "not found" });
  } catch (error) {
    return send(res, 500, { error: error instanceof Error ? error.message : "error" });
  }
}).listen(PORT, "127.0.0.1", () => console.log(`agng2-cloud-bridge play surface on http://127.0.0.1:${PORT}/`));
