"""Local dashboard: ``python -m logsentinel serve --authlog /var/log/auth.log``.

Same spirit as the tool: zero dependencies, loopback by default, no build step.
The page is one HTML string, the data is one JSON endpoint, and every request
re-scans the log file - so a refresh is a *live* view, not a snapshot from
startup. Evidence lines travel with the findings, exactly like the reports.

Security posture worth stating out loud: this serves the contents of an auth
log, so it binds ``127.0.0.1`` unless you explicitly pass ``--host``. There is
no authentication, because there is no legitimate reason to expose it.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from . import __version__
from .detectors import run_all
from .parsers import parse_file
from .report import build_meta
from .scoring import summarize

PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LogSentinel - __SOURCE__</title>
<style>
  :root {
    --bg: #0d1117; --panel: #161b22; --line: #21262d; --text: #e6edf3;
    --muted: #8b949e; --green: #3fb950; --amber: #d29922; --red: #f85149;
    --orange: #db6d28; --blue: #58a6ff;
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--text);
         font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
  header { padding: 22px 28px 14px; border-bottom: 1px solid var(--line);
           display: flex; align-items: baseline; gap: 14px; flex-wrap: wrap; }
  h1 { font-size: 19px; margin: 0; letter-spacing: .2px; }
  h1 span { color: var(--green); }
  .src { color: var(--muted); font: 12px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace; }
  .wrap { max-width: 1080px; margin: 0 auto; padding: 24px 28px 60px; }
  .top { display: flex; gap: 26px; align-items: center; flex-wrap: wrap;
         background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
         padding: 22px 26px; }
  .gauge { width: 132px; height: 132px; border-radius: 50%; flex: 0 0 auto;
           display: grid; place-items: center; position: relative;
           background: conic-gradient(var(--ring) calc(var(--pct) * 1%), #21262d 0); }
  .gauge::after { content: ""; position: absolute; inset: 11px; border-radius: 50%;
                  background: var(--panel); }
  .gauge .num { position: relative; z-index: 1; text-align: center; }
  .gauge .score { font-size: 30px; font-weight: 650; display: block; line-height: 1; }
  .gauge .grade { font-size: 12px; color: var(--muted); letter-spacing: 1.6px; }
  .facts { flex: 1 1 320px; }
  .verdict { font-size: 17px; font-weight: 600; margin: 0 0 6px; }
  .meta { color: var(--muted); font-size: 13px; margin: 0 0 12px; }
  .chips { display: flex; gap: 8px; flex-wrap: wrap; }
  .chip { font: 12px/1 ui-monospace, SFMono-Regular, Menlo, monospace;
          padding: 6px 9px; border-radius: 6px; border: 1px solid var(--line);
          background: #0d1117; color: var(--muted); }
  .chip b { color: var(--text); font-weight: 600; }
  .chip.new { border-color: var(--amber); color: var(--amber); }
  .sev.newbadge { background: rgba(210,153,34,.15); color: var(--amber);
                  border: 1px solid rgba(210,153,34,.5); }
  .bar { display: flex; gap: 7px; flex-wrap: wrap; margin: 22px 0 10px; align-items: center; }
  .bar .label { color: var(--muted); font-size: 12px; text-transform: uppercase;
                letter-spacing: 1.2px; margin-right: 4px; }
  button.f { background: #161b22; color: var(--muted); border: 1px solid var(--line);
             border-radius: 999px; padding: 6px 13px; font-size: 12.5px; cursor: pointer;
             font-family: inherit; }
  button.f:hover { border-color: #30363d; color: var(--text); }
  button.f[aria-pressed="true"] { background: #21262d; color: var(--text);
                                  border-color: #3d444d; }
  .count { color: var(--muted); font-size: 12px; margin-left: auto; }
  .card { background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
          margin: 12px 0; overflow: hidden; border-left-width: 3px; }
  .card.critical { border-left-color: var(--red); }
  .card.high { border-left-color: var(--orange); }
  .card.medium { border-left-color: var(--amber); }
  .card.low { border-left-color: var(--blue); }
  .chead { display: flex; gap: 12px; align-items: baseline; padding: 14px 18px;
           cursor: pointer; }
  .sev { font: 11px/1 ui-monospace, SFMono-Regular, Menlo, monospace;
         padding: 4px 7px; border-radius: 5px; flex: 0 0 auto; letter-spacing: .6px; }
  .sev.critical { background: rgba(248,81,73,.14); color: var(--red);
                  border: 1px solid rgba(248,81,73,.4); }
  .sev.high { background: rgba(219,109,40,.14); color: var(--orange);
              border: 1px solid rgba(219,109,40,.4); }
  .sev.medium { background: rgba(210,153,34,.14); color: var(--amber);
                border: 1px solid rgba(210,153,34,.4); }
  .sev.low { background: rgba(88,166,255,.14); color: var(--blue);
             border: 1px solid rgba(88,166,255,.4); }
  .ctitle { font-weight: 550; flex: 1 1 auto; }
  .cmeta { color: var(--muted); font: 12px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace; }
  .cbody { display: none; padding: 0 18px 16px; }
  .card.open .cbody { display: block; }
  .kv { display: grid; grid-template-columns: max-content 1fr; gap: 4px 14px;
        font-size: 13px; margin: 0 0 12px; }
  .kv dt { color: var(--muted); }
  .kv dd { margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }
  pre { background: #0d1117; border: 1px solid var(--line); border-radius: 7px;
        padding: 11px 13px; overflow-x: auto; margin: 0;
        font: 12px/1.55 ui-monospace, SFMono-Regular, Menlo, monospace; color: #c9d1d9; }
  .empty { text-align: center; padding: 48px 20px; color: var(--muted); }
  .empty b { color: var(--green); display: block; font-size: 16px; margin-bottom: 6px; }
  footer { color: #6e7681; font-size: 12px; margin-top: 26px; text-align: center; }
  .live { display: inline-flex; align-items: center; gap: 6px; color: var(--muted); font-size: 12px; }
  .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--green);
         animation: pulse 2s infinite; }
  @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: .25; } }
  @media (max-width: 620px) { .wrap { padding: 18px 16px 48px; } header { padding: 16px; } }
</style>
</head>
<body>
<header>
  <h1><span>&gt;</span> logsentinel</h1>
  <span class="src" id="source">__SOURCE__</span>
  <span class="live" style="margin-left:auto"><span class="dot"></span>
    live &middot; refresh __REFRESH__s</span>
</header>
<div class="wrap">
  <section class="top">
    <div class="gauge" id="gauge"><div class="num">
      <span class="score" id="score">-</span>
      <span class="grade" id="grade">-</span>
    </div></div>
    <div class="facts">
      <p class="verdict" id="verdict">scanning...</p>
      <p class="meta" id="meta"></p>
      <div class="chips" id="chips"></div>
    </div>
  </section>
  <div class="bar">
    <span class="label">filter</span>
    <button class="f" data-sev="all" aria-pressed="true">all</button>
    <button class="f" data-sev="critical" aria-pressed="false">critical</button>
    <button class="f" data-sev="high" aria-pressed="false">high</button>
    <button class="f" data-sev="medium" aria-pressed="false">medium</button>
    <button class="f" data-sev="low" aria-pressed="false">low</button>
    <span class="count" id="count"></span>
  </div>
  <div id="list"></div>
  <footer>LogSentinel __VERSION__ &middot; every finding carries its evidence lines
    &middot; score is triage, not a probability</footer>
</div>
<script>
const RING = {A: "var(--green)", B: "var(--blue)", C: "var(--amber)",
              D: "var(--orange)", F: "var(--red)"};
let DATA = null, FILTER = "all";

function esc(node, text) { node.textContent = text; return node; }

function drawChips(summary) {
  const chips = document.getElementById("chips");
  chips.replaceChildren();
  const order = ["critical", "high", "medium", "low"];
  let any = false;
  for (const sev of order) {
    const n = (summary.by_severity || {})[sev];
    if (!n) continue;
    any = true;
    const c = document.createElement("span");
    c.className = "chip";
    c.append(document.createTextNode(sev + " "));
    const b = document.createElement("b");
    b.textContent = n;
    c.append(b);
    chips.append(c);
  }
  if (!any) {
    const c = document.createElement("span");
    c.className = "chip";
    c.textContent = "no findings";
    chips.append(c);
  }
  if (summary.new !== undefined) {
    const c = document.createElement("span");
    c.className = "chip new";
    c.append(document.createTextNode("new "));
    const b = document.createElement("b");
    b.textContent = summary.new;
    c.append(b);
    chips.append(c);
  }
}

function card(f) {
  const el = document.createElement("article");
  el.className = "card " + f.severity;
  if (f.severity === "critical") el.classList.add("open");

  const head = document.createElement("div");
  head.className = "chead";
  const sev = document.createElement("span");
  sev.className = "sev " + f.severity;
  sev.textContent = f.severity.toUpperCase();
  const title = document.createElement("span");
  title.className = "ctitle";
  title.textContent = f.title;
  if (f.new) {
    const badge = document.createElement("span");
    badge.className = "sev newbadge";
    badge.textContent = "NEW";
    head.append(badge);
  }
  const meta = document.createElement("span");
  meta.className = "cmeta";
  meta.textContent = f.count + " event" + (f.count === 1 ? "" : "s");
  head.append(sev, title, meta);
  head.addEventListener("click", () => el.classList.toggle("open"));

  const body = document.createElement("div");
  body.className = "cbody";

  const dl = document.createElement("dl");
  dl.className = "kv";
  const rows = [["id", f.id], ["detector", f.detector],
                ["first seen", f.first_seen], ["last seen", f.last_seen]];
  for (const [k, v] of Object.entries(f.details || {})) {
    if (v === null || v === undefined || v === "" ||
        (Array.isArray(v) && v.length === 0)) continue;
    rows.push([k.replaceAll("_", " "), Array.isArray(v) ? v.join(", ") : String(v)]);
  }
  for (const [k, v] of rows) {
    const dt = document.createElement("dt"); dt.textContent = k;
    const dd = document.createElement("dd"); dd.textContent = v;
    dl.append(dt, dd);
  }
  body.append(dl);

  const pre = document.createElement("pre");
  pre.textContent = (f.evidence || []).join("\\n");
  body.append(pre);

  el.append(head, body);
  return el;
}

function render() {
  if (!DATA) return;
  const {summary, findings, meta} = DATA;
  const gauge = document.getElementById("gauge");
  gauge.style.setProperty("--pct", summary.score);
  gauge.style.setProperty("--ring", RING[summary.grade] || "var(--blue)");
  document.getElementById("score").textContent = summary.score;
  document.getElementById("grade").textContent = "GRADE " + summary.grade;
  document.getElementById("verdict").textContent = summary.verdict;
  document.getElementById("meta").textContent =
    summary.total_events + " auth events parsed, " + summary.findings +
    " finding(s) - generated " + (meta.generated_at || "");
  drawChips(summary);

  const shown = FILTER === "all" ? findings
                                : findings.filter(f => f.severity === FILTER);
  document.getElementById("count").textContent =
    shown.length + " of " + findings.length + " shown";

  const list = document.getElementById("list");
  list.replaceChildren();
  if (!findings.length) {
    const empty = document.createElement("div");
    empty.className = "empty";
    const b = document.createElement("b");
    b.textContent = "Nothing anomalous.";
    empty.append(b, document.createTextNode(
      "The log is boring - that is the good outcome."));
    list.append(empty);
    return;
  }
  if (!shown.length) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = "No " + FILTER + " findings in this log.";
    list.append(empty);
    return;
  }
  for (const f of shown) list.append(card(f));
}

async function refresh() {
  try {
    const res = await fetch("/api/report", {cache: "no-store"});
    DATA = await res.json();
    render();
  } catch (err) {
    document.getElementById("verdict").textContent = "scan failed - is the log still readable?";
  }
}

for (const btn of document.querySelectorAll("button.f")) {
  btn.addEventListener("click", () => {
    FILTER = btn.dataset.sev;
    for (const b of document.querySelectorAll("button.f")) {
      b.setAttribute("aria-pressed", String(b === btn));
    }
    render();
  });
}

refresh();
setInterval(refresh, __REFRESH_MS__);
</script>
</body>
</html>
"""


def build_page(source: str, refresh_seconds: int) -> str:
    return (PAGE.replace("__SOURCE__", _esc(source))
                .replace("__REFRESH__", str(refresh_seconds))
                .replace("__REFRESH_MS__", str(max(1, refresh_seconds) * 1000))
                .replace("__VERSION__", __version__))


def _esc(text: str) -> str:
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def scan_log(authlog: str, options: dict | None = None, year: int | None = None,
             baseline: str | None = None) -> dict:
    """One scan, shaped for the API. Raises FileNotFoundError if the log is gone.

    The baseline is re-read on every request, like the log itself: edit the file
    and the page's "new" markers follow without restarting the server.
    """
    events = parse_file(authlog, year=year)
    findings = run_all(events, options)
    summary = summarize(events, findings)
    if baseline:
        from .baseline import annotate, load_ids

        summary["new"] = annotate(findings, load_ids(baseline))
        options = {**(options or {}), "baseline": baseline}
    meta = build_meta(authlog, options or {})
    return {"summary": summary, "findings": findings, "meta": meta}


def make_handler(authlog: str, options: dict | None, year: int | None, refresh: int,
                 baseline: str | None = None):
    class Handler(BaseHTTPRequestHandler):
        server_version = "LogSentinel/" + __version__

        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802 - http.server API
            path = urlparse(self.path).path
            if path == "/":
                page = build_page(authlog, refresh).encode("utf-8")
                self._send(200, page, "text/html; charset=utf-8")
                return
            if path == "/api/report":
                try:
                    payload = scan_log(authlog, options, year, baseline)
                except OSError as exc:
                    error = json.dumps({"error": str(exc)}).encode("utf-8")
                    self._send(503, error, "application/json; charset=utf-8")
                    return
                body = json.dumps(payload, default=str).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
                return
            self._send(404, b'{"error":"not found"}', "application/json; charset=utf-8")

        do_HEAD = do_GET

        def log_message(self, fmt: str, *args) -> None:  # keep the console quiet
            pass

    return Handler


def make_server(authlog: str, host: str = "127.0.0.1", port: int = 8800,
                options: dict | None = None, year: int | None = None,
                refresh: int = 5, baseline: str | None = None) -> ThreadingHTTPServer:
    handler = make_handler(authlog, options, year, refresh, baseline)
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server


def serve(authlog: str, host: str = "127.0.0.1", port: int = 8800,
          options: dict | None = None, year: int | None = None,
          refresh: int = 5, on_ready=None, baseline: str | None = None) -> None:
    """Block on the dashboard until Ctrl-C."""
    server = make_server(authlog, host, port, options, year, refresh, baseline)
    url = f"http://{host}:{server.server_address[1]}"
    if on_ready:
        on_ready(url, server)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()


def serve_in_thread(authlog: str, **kwargs) -> tuple[ThreadingHTTPServer, str]:
    """Start the dashboard in a background thread (used by tests)."""
    server = make_server(authlog, **kwargs)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    return server, f"http://{host}:{port}"
