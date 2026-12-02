// Capture the website's app screenshots from a seeded local FW-GUI.
//
//   node capture.mjs <base url> <cookies.json> <out dir>
//
// cookies.json is what seed.py prints. Drives headless Chrome over the
// DevTools protocol on port 9471, at 1440x900 CSS px and 2x device pixels.
import { spawn } from "node:child_process";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";

const [BASE, COOKIES, OUT] = process.argv.slice(2);
const PORT = 9471;
const CHROME = process.env.CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
mkdirSync(OUT, { recursive: true });

// Each shot: a page, optional JS to run there (it may navigate), and a height.
const SHOTS = [
  { file: "start", path: "/start" },
  { file: "chains", path: "/chain_view", height: 640, js: `(() => { const t = [...document.querySelectorAll('a,button')].find(e => e.textContent.trim() === 'WAN_IN'); t && t.click(); })()` },
  { file: "groups", path: "/group_view" },
  { file: "interfaces", path: "/interface_view" },
  { file: "filters", path: "/filter_view" },
  { file: "visualize-flow", path: "/visualize", height: 1000 },
  { file: "visualize-zones", path: "/visualize", width: 1720, height: 1000, js: `(() => { [...document.querySelectorAll('button,a')].find(e => /zone matrix/i.test(e.textContent))?.click(); })()` },
  { file: "visualize-refs", path: "/visualize", height: 1000, js: `(() => { [...document.querySelectorAll('button,a')].find(e => /reference map/i.test(e.textContent))?.click(); })()` },
  { file: "visualize-sankey", path: "/visualize", height: 1000, js: `(() => { [...document.querySelectorAll('button,a')].find(e => /sankey/i.test(e.textContent))?.click(); })()` },
  { file: "configurations", path: "/configurations" },
  { file: "display-config", path: "/display_config" },
  // The seeded host is fictional, so hide the "cannot connect" banner.
  { file: "push", path: "/configuration_push", js: `document.querySelectorAll('.alert').forEach(e => e.remove())` },
  { file: "release", path: "/configuration_release" },
  { file: "snapshots", path: "/snapshots" },
  { file: "import-report", path: "/configurations", navigates: true, js: `(() => {
      const f = [...document.querySelectorAll('form')].find(f => f.querySelector('textarea[name=config_json]'));
      f.querySelector('[name=source][value=text]')?.click();
      f.querySelector('[name=config_name]').value = 'edge-fw-02';
      f.querySelector('[name=config_json]').value = ${JSON.stringify(readFileSync(new URL("./edge-fw-01.json", import.meta.url), "utf8"))};
      f.requestSubmit ? f.requestSubmit() : f.submit();
    })()` },
  { file: "set-merge", path: "/configurations", navigates: true, js: `(() => {
      const f = [...document.querySelectorAll('form')].find(f => f.querySelector('textarea[name=set_commands]'));
      f.querySelector('[name=target]').value = 'edge-fw-01';
      f.querySelector('[name=set_commands]').value = [
        "set firewall group address-group WEB_SERVERS address '172.16.20.12'",
        "set firewall ipv4 name WAN_IN rule 50 action 'accept'",
        "set firewall ipv4 name WAN_IN rule 50 description 'SMTP to mail relay'",
        "set firewall ipv4 name WAN_IN rule 50 protocol 'tcp'",
        "set firewall ipv4 name WAN_IN rule 50 destination address '172.16.20.25'",
        "set firewall ipv4 name WAN_IN rule 50 destination port '25'",
        "set firewall ipv4 name WAN_LOCAL rule 30 description 'Allow ping (rate limited)'",
        "set system host-name 'edge-fw-01'"
      ].join("\\n");
      const b = [...f.querySelectorAll('button,input[type=submit]')].find(b => /preview/i.test(b.textContent || b.value)) || f.querySelector('[type=submit]');
      b.click();
    })()` },
];

const chrome = spawn(CHROME, ["--headless=new", `--remote-debugging-port=${PORT}`, "--user-data-dir=/tmp/fwgui-capture-profile",
  "--hide-scrollbars", "--force-prefers-reduced-motion", "about:blank"], { stdio: "ignore" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let ws, opened;
for (let i = 0; i < 60 && !ws; i++) {
  try {
    const pages = await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json();
    const p = pages.find((x) => x.type === "page");
    if (p) {
      ws = new WebSocket(p.webSocketDebuggerUrl);
      opened = new Promise((r) => (ws.onopen = r)); // attach before any await
    }
  } catch {}
  if (!ws) await sleep(250);
}
if (!ws) throw new Error("Chrome DevTools did not come up on port " + PORT);
await opened;
let id = 0;
const pending = new Map();
ws.onmessage = (m) => { const d = JSON.parse(m.data); if (d.id && pending.has(d.id)) { pending.get(d.id)(d); pending.delete(d.id); } };
const send = (method, params = {}) => new Promise((r) => { const i = ++id; pending.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });

await send("Page.enable");
await send("Network.enable");
const host = new URL(BASE).hostname;
for (const [name, value] of Object.entries(JSON.parse(readFileSync(COOKIES, "utf8")))) {
  await send("Network.setCookie", { name, value, domain: host, path: "/" });
}

for (const s of SHOTS) {
  const width = s.width || 1440, height = s.height || 900;
  await send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 2, mobile: false });
  await send("Page.navigate", { url: BASE + s.path });
  await sleep(1500);
  if (s.js) {
    await send("Runtime.evaluate", { expression: s.js });
    await sleep(s.navigates ? 2500 : 1200);
  }
  const shot = await send("Page.captureScreenshot", { format: "png", clip: { x: 0, y: 0, width, height, scale: 1 } });
  writeFileSync(`${OUT}/${s.file}.png`, Buffer.from(shot.result.data, "base64"));
  console.log("captured", s.file);
}
ws.close();
chrome.kill();
