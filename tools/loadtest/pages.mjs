// Page load in a real browser against the running load-test stack (needs playwright: PW=/path/to/node_modules/playwright).
//   LT_PORT=19730 LT_ADMIN_PASSWORD=... PW=... node pages.mjs
// Per page: time until the network is quiet, API requests and bytes, the slowest API call, DOM size, main-thread long tasks.
const { chromium } = await import(process.env.PW ? `${process.env.PW}/index.mjs` : "playwright");
const base = `http://127.0.0.1:${process.env.LT_PORT || 19730}`;
const browser = await chromium.launch(process.env.PW_CHROME ? { executablePath: process.env.PW_CHROME } : {});
const context = await browser.newContext({ baseURL: base, viewport: { width: 1366, height: 900 } });
const login = await context.request.post(`${base}/api/auth/login`, {
  data: { username: "admin", password: process.env.LT_ADMIN_PASSWORD }, headers: { Origin: base },
});
if (!login.ok()) throw new Error(`login ${login.status()}`);
await context.addInitScript(() => {
  window.__long = [];
  new PerformanceObserver((list) => list.getEntries().forEach((e) => window.__long.push(e.duration))).observe({ type: "longtask", buffered: true });
});
const report = {};
for (const path of ["/dashboard", "/hosts", "/rules", "/aliases", "/logs", "/audit"]) {
  const runs = [];
  for (let i = 0; i < 3; i++) {
    const page = await context.newPage();
    const api = [];
    const started = new Map();
    page.on("request", (r) => started.set(r, Date.now()));
    page.on("requestfinished", async (r) => {
      if (!r.url().includes("/api/")) return;
      const sizes = await r.sizes().catch(() => null);
      api.push({ url: r.url().replace(base, ""), ms: Date.now() - started.get(r), bytes: sizes?.responseBodySize ?? 0 });
    });
    const t0 = Date.now();
    await page.goto(path, { waitUntil: "load" });
    await page.waitForLoadState("networkidle", { timeout: 60000 }).catch(() => {});
    const idle = Date.now() - t0 - 500; // "networkidle" waits for 500 ms of silence
    const dom = await page.evaluate(() => ({ nodes: document.getElementsByTagName("*").length, rows: document.querySelectorAll("tbody tr").length,
      longMs: Math.round(window.__long.reduce((a, b) => a + b, 0)), longestMs: Math.round(Math.max(0, ...window.__long)) }));
    const slow = [...api].sort((a, b) => b.ms - a.ms)[0];
    runs.push({ idle_ms: idle, api_requests: api.length, api_kb: Math.round(api.reduce((a, r) => a + r.bytes, 0) / 1024),
      slowest_api: slow ? `${slow.ms} ms ${slow.url.split("?")[0]}` : null, ...dom });
    await page.close();
  }
  runs.sort((a, b) => a.idle_ms - b.idle_ms);
  report[path] = runs[1];
  console.error(path, JSON.stringify(runs[1]));
}
console.log(JSON.stringify(report, null, 1));
await browser.close();
