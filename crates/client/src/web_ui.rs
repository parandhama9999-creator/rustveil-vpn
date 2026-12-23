use crate::TunnelEngine;
use anyhow::Result;
use serde::Deserialize;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const DASHBOARD_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>RustVeil VPN — Live Dashboard</title>
<style>
  :root {
    --bg: #0b1020;
    --card: #141c33;
    --border: #243154;
    --text: #e6ecff;
    --muted: #8ea0c9;
    --ok: #22c55e;
    --warn: #f59e0b;
    --err: #ef4444;
    --accent: #38bdf8;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: system-ui, -apple-system, sans-serif;
    background: var(--bg); color: var(--text); padding: 20px;
  }
  .wrap { max-width: 960px; margin: 0 auto; }
  header { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 18px; }
  h1 { margin: 0; font-size: 22px; letter-spacing: 0.3px; }
  .badge { padding: 6px 12px; border-radius: 999px; font-size: 13px; font-weight: 600; background: #1f2937; }
  .badge.connected { background: rgba(34,197,94,.18); color: var(--ok); }
  .badge.connecting, .badge.reconnecting { background: rgba(245,158,11,.18); color: var(--warn); }
  .badge.kill_switch_blocked, .badge.disconnected { background: rgba(239,68,68,.18); color: var(--err); }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; margin-bottom: 16px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 14px 16px; }
  .label { color: var(--muted); font-size: 12px; margin-bottom: 6px; }
  .value { font-size: 20px; font-weight: 700; }
  .controls { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; }
  button, select {
    background: #1e2a4a; color: var(--text); border: 1px solid var(--border);
    border-radius: 10px; padding: 8px 14px; font-size: 14px; cursor: pointer;
  }
  button.on { background: rgba(34,197,94,.2); border-color: var(--ok); color: var(--ok); }
  button.off { background: rgba(239,68,68,.15); border-color: var(--err); color: var(--err); }
  pre {
    background: #080d1a; border: 1px solid var(--border); border-radius: 12px;
    padding: 12px; max-height: 240px; overflow: auto; font-size: 12px; color: #b9c9f5; margin: 0;
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>RustVeil VPN</h1>
    <span id="stateBadge" class="badge">loading...</span>
  </header>

  <div class="grid">
    <div class="card"><div class="label">Active Profile</div><div id="profileName" class="value">—</div></div>
    <div class="card"><div class="label">Latency</div><div id="latency" class="value">— ms</div></div>
    <div class="card"><div class="label">Upload (TX)</div><div id="txBytes" class="value">0 B</div></div>
    <div class="card"><div class="label">Download (RX)</div><div id="rxBytes" class="value">0 B</div></div>
    <div class="card"><div class="label">Active / Total Streams</div><div id="streams" class="value">0 / 0</div></div>
    <div class="card"><div class="label">DoH Queries (Fail)</div><div id="dohCount" class="value">0 (0)</div></div>
    <div class="card"><div class="label">Kill Switch Blocked</div><div id="ksBlocked" class="value">0</div></div>
    <div class="card"><div class="label">Uptime</div><div id="uptime" class="value">0s</div></div>
  </div>

  <div class="card" style="margin-bottom:16px">
    <div class="label">Controls</div>
    <div class="controls">
      <select id="profileSelect" onchange="switchProfile(this.value)"></select>
      <button id="ksBtn" onclick="toggleKillSwitch()">Kill Switch: ...</button>
      <button id="dohBtn" onclick="toggleDoh()">DoH Leak Shield: ...</button>
    </div>
  </div>

  <div class="card">
    <div class="label">Recent Logs</div>
    <pre id="logs">Waiting for events...</pre>
  </div>
</div>

<script>
let currentStats = null;
function fmtBytes(b) {
  if (b < 1024) return b + " B";
  const u = ["KB","MB","GB","TB"];
  let i = -1; do { b /= 1024; i++; } while (b >= 1024 && i < u.length - 1);
  return b.toFixed(2) + " " + u[i];
}
async function refresh() {
  try {
    const [sRes, pRes, lRes] = await Promise.all([
      fetch("/api/stats"), fetch("/api/profiles"), fetch("/api/logs")
    ]);
    const s = await sRes.json();
    const profiles = await pRes.json();
    const logs = await lRes.json();
    currentStats = s;

    const badge = document.getElementById("stateBadge");
    badge.textContent = s.state.replaceAll("_", " ").toUpperCase();
    badge.className = "badge " + s.state;

    document.getElementById("profileName").textContent = s.active_profile_name || s.active_profile_id;
    document.getElementById("latency").textContent = s.last_latency_ms + " ms";
    document.getElementById("txBytes").textContent = fmtBytes(s.tx_bytes);
    document.getElementById("rxBytes").textContent = fmtBytes(s.rx_bytes);
    document.getElementById("streams").textContent = s.active_streams + " / " + s.total_streams;
    document.getElementById("dohCount").textContent = s.doh_queries + " (" + s.doh_failures + ")";
    document.getElementById("ksBlocked").textContent = s.blocked_by_kill_switch;
    document.getElementById("uptime").textContent = s.uptime_secs + "s";

    const ksBtn = document.getElementById("ksBtn");
    ksBtn.textContent = "Kill Switch: " + (s.kill_switch_enabled ? "ON" : "OFF");
    ksBtn.className = s.kill_switch_enabled ? "on" : "off";

    const dohBtn = document.getElementById("dohBtn");
    dohBtn.textContent = "DoH Leak Shield: " + (s.doh_enabled ? "ON" : "OFF");
    dohBtn.className = s.doh_enabled ? "on" : "off";

    const sel = document.getElementById("profileSelect");
    if (sel.options.length !== profiles.length) {
      sel.innerHTML = "";
      for (const p of profiles) {
        const o = document.createElement("option");
        o.value = p.id;
        o.textContent = p.name + (p.region ? " (" + p.region + ")" : "");
        sel.appendChild(o);
      }
    }
    sel.value = s.active_profile_id;

    document.getElementById("logs").textContent = logs.slice(-25).reverse()
      .map(e => new Date(e.ts_secs * 1000).toLocaleTimeString() + " [" + e.level + "] " + e.message)
      .join("\n") || "No logs yet";
  } catch (e) {
    console.error(e);
  }
}
async function switchProfile(id) {
  await fetch("/api/profile/switch", {
    method: "POST", headers: {"Content-Type":"application/json"},
    body: JSON.stringify({ id })
  });
  refresh();
}
async function toggleKillSwitch() {
  if (!currentStats) return;
  await fetch("/api/kill-switch", {
    method: "POST", headers: {"Content-Type":"application/json"},
    body: JSON.stringify({ enabled: !currentStats.kill_switch_enabled })
  });
  refresh();
}
async function toggleDoh() {
  if (!currentStats) return;
  await fetch("/api/doh", {
    method: "POST", headers: {"Content-Type":"application/json"},
    body: JSON.stringify({ enabled: !currentStats.doh_enabled })
  });
  refresh();
}
refresh();
setInterval(refresh, 1500);
</script>
</body>
</html>
"#;

#[derive(Deserialize)]
struct SwitchReq {
    id: String,
}

#[derive(Deserialize)]
struct ToggleReq {
    enabled: bool,
}

pub async fn run_web_ui(
    addr: String,
    engine: Arc<TunnelEngine>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let listener = TcpListener::bind(&addr).await?;
    engine
        .stats
        .push_log("INFO", format!("Web UI listening at http://{addr}"));
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { continue; };
                let eng = Arc::clone(&engine);
                tokio::spawn(async move {
                    let _ = handle_http(stream, eng).await;
                });
            }
        }
    }
    Ok(())
}

async fn handle_http(mut stream: TcpStream, engine: Arc<TunnelEngine>) -> Result<()> {
    let mut buf = vec![0u8; 8192];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let path = parts.next().unwrap_or("/");
    let body = req.split("\r\n\r\n").nth(1).unwrap_or("");

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            write_resp(&mut stream, "200 OK", "text/html; charset=utf-8", DASHBOARD_HTML.as_bytes()).await?;
        }
        ("GET", "/api/stats") => {
            let json = serde_json::to_vec(&engine.stats.snapshot())?;
            write_resp(&mut stream, "200 OK", "application/json", &json).await?;
        }
        ("GET", "/api/profiles") => {
            let json = serde_json::to_vec(&engine.list_profiles_public())?;
            write_resp(&mut stream, "200 OK", "application/json", &json).await?;
        }
        ("GET", "/api/logs") => {
            let json = serde_json::to_vec(&engine.stats.recent_logs())?;
            write_resp(&mut stream, "200 OK", "application/json", &json).await?;
        }
        ("POST", "/api/profile/switch") => match serde_json::from_str::<SwitchReq>(body) {
            Ok(req) => match engine.switch_profile(&req.id) {
                Ok(()) => {
                    write_resp(&mut stream, "200 OK", "application/json", br#"{"ok":true}"#).await?;
                }
                Err(e) => {
                    let msg = serde_json::to_vec(&serde_json::json!({ "ok": false, "error": e.to_string() }))?;
                    write_resp(&mut stream, "400 Bad Request", "application/json", &msg).await?;
                }
            },
            Err(e) => {
                let msg = serde_json::to_vec(&serde_json::json!({ "ok": false, "error": e.to_string() }))?;
                write_resp(&mut stream, "400 Bad Request", "application/json", &msg).await?;
            }
        },
        ("POST", "/api/kill-switch") => match serde_json::from_str::<ToggleReq>(body) {
            Ok(req) => {
                engine.set_kill_switch(req.enabled);
                write_resp(&mut stream, "200 OK", "application/json", br#"{"ok":true}"#).await?;
            }
            Err(e) => {
                let msg = serde_json::to_vec(&serde_json::json!({ "ok": false, "error": e.to_string() }))?;
                write_resp(&mut stream, "400 Bad Request", "application/json", &msg).await?;
            }
        },
        ("POST", "/api/doh") => match serde_json::from_str::<ToggleReq>(body) {
            Ok(req) => {
                engine.set_doh_enabled(req.enabled);
                write_resp(&mut stream, "200 OK", "application/json", br#"{"ok":true}"#).await?;
            }
            Err(e) => {
                let msg = serde_json::to_vec(&serde_json::json!({ "ok": false, "error": e.to_string() }))?;
                write_resp(&mut stream, "400 Bad Request", "application/json", &msg).await?;
            }
        },
        _ => {
            write_resp(&mut stream, "404 Not Found", "text/plain", b"not found").await?;
        }
    }
    Ok(())
}

async fn write_resp(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) -> Result<()> {
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}
