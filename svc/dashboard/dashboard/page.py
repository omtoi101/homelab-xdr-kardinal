"""The dashboard page: one self-contained HTML string (inline CSS + vanilla JS, no external assets, no build step).

It fetches /api/overview, /api/events and /api/activity and renders them. It carries an optional token (from its own
?token= query) as X-Dashboard-Token on every fetch, so a bookmarked URL works when the dashboard requires a token.
There is nothing interactive that changes state: every link opens another service's own UI in a new tab.
"""

PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>lab dashboard</title>
<style>
  :root{
    --bg:#0e1116; --panel:#171c24; --panel2:#1e2530; --line:#2a323f; --fg:#e6edf3; --dim:#9aa7b4;
    --high:#f85149; --med:#e3a008; --low:#58a6ff; --info:#8b96a3; --ok:#3fb950; --down:#f85149;
    --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  }
  /* dark by default, whatever the OS prefers; light only when the page sets data-theme="light" */
  :root{color-scheme:dark}
  :root[data-theme="light"]{
    color-scheme:light;
    --bg:#f4f6f9; --panel:#fff; --panel2:#f0f3f7; --line:#dce2ea; --fg:#1c2128; --dim:#5b6673;
    --high:#cf222e; --med:#9a6700; --low:#0969da; --info:#6e7781; --ok:#1a7f37; --down:#cf222e;
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
  header{display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding:14px 16px;border-bottom:1px solid var(--line);background:var(--panel)}
  header h1{font-size:16px;margin:0;font-weight:600;letter-spacing:.2px}
  header .sub{color:var(--dim);font-size:12px}
  header .right{margin-left:auto;display:flex;align-items:center;gap:14px;font-size:12px;color:var(--dim)}
  .dot{display:inline-block;width:8px;height:8px;border-radius:50%;vertical-align:middle;margin-right:5px}
  .dot.ok{background:var(--ok)} .dot.down{background:var(--down)} .dot.unknown{background:var(--info)}
  main{padding:16px;max-width:1280px;margin:0 auto}
  .grid{display:grid;gap:14px}
  .kpis{grid-template-columns:repeat(auto-fit,minmax(150px,1fr))}
  .cols{grid-template-columns:repeat(auto-fit,minmax(320px,1fr));margin-top:14px}
  .card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px}
  .card h2{font-size:12px;text-transform:uppercase;letter-spacing:.6px;color:var(--dim);margin:0 0 10px}
  .kpi{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
  .kpi .n{font-size:26px;font-weight:700;line-height:1.1}
  .kpi .l{color:var(--dim);font-size:12px;margin-top:3px}
  .kpi.alarm{border-color:var(--high)} .kpi.warn{border-color:var(--med)}
  .svc{display:flex;align-items:center;gap:9px;padding:7px 0;border-bottom:1px solid var(--line);font-size:13px}
  .svc:last-child{border-bottom:0}
  .svc .nm{flex:1}
  .svc .meta{color:var(--dim);font-size:11px;font-family:var(--mono)}
  a{color:var(--low);text-decoration:none} a:hover{text-decoration:underline}
  table{width:100%;border-collapse:collapse;font-size:12.5px}
  th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--line);vertical-align:top}
  th{color:var(--dim);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.4px;position:sticky;top:0;background:var(--panel)}
  td.mono,.mono{font-family:var(--mono)}
  .scroll{max-height:420px;overflow:auto}
  .badge{display:inline-block;padding:1px 7px;border-radius:999px;font-size:11px;font-weight:600;font-family:var(--mono)}
  .sev-HIGH{background:rgba(248,81,73,.16);color:var(--high)} .sev-MED{background:rgba(227,160,8,.16);color:var(--med)}
  .sev-LOW{background:rgba(88,166,255,.16);color:var(--low)} .sev-INFO{background:rgba(139,150,163,.16);color:var(--info)}
  .pill{font-family:var(--mono);font-size:11px;color:var(--dim);background:var(--panel2);border:1px solid var(--line);border-radius:6px;padding:1px 6px}
  .muted{color:var(--dim)} .err{color:var(--high)}
  .host{display:flex;align-items:center;gap:8px;padding:7px 0;border-bottom:1px solid var(--line)}
  .host:last-child{border-bottom:0}
  .host .hn{flex:1;font-weight:600}
  .barlabel{font-family:var(--mono);font-size:11px}
  .filters{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px}
  .filters button{background:var(--panel2);border:1px solid var(--line);color:var(--fg);border-radius:6px;padding:3px 9px;font-size:12px;cursor:pointer}
  .filters button.on{border-color:var(--low);color:var(--low)}
  code{font-family:var(--mono);font-size:11.5px;background:var(--panel2);border:1px solid var(--line);border-radius:5px;padding:1px 5px}
  footer{max-width:1280px;margin:10px auto 30px;padding:0 16px;color:var(--dim);font-size:11px}
  .empty{color:var(--dim);font-style:italic;padding:8px 0}
  .tbl{overflow-x:auto}
  /* Phones: every table row becomes a wrapped block, so nothing is clipped and nothing scrolls sideways. */
  @media (max-width:640px){
    main{padding:10px}
    header{padding:12px 16px}
    header .right{margin-left:0;width:100%;justify-content:space-between}
    table.stack thead{display:none}
    table.stack tr{display:block;padding:7px 0;border-bottom:1px solid var(--line)}
    table.stack td{display:inline-block;border:0;padding:1px 8px 1px 0;vertical-align:baseline}
    table.stack td.wide{display:block;padding-top:2px}
    .d{display:none}
    .scroll{max-height:none}
  }
</style>
</head>
<body>
<header>
  <h1>lab dashboard</h1>
  <span class="sub" id="subtitle">the lab on one screen &mdash; read only</span>
  <span class="right">
    <span id="genat">&hellip;</span>
    <span><span class="dot unknown" id="livedot"></span><span id="livetxt">connecting</span></span>
  </span>
</header>
<main>
  <div class="grid kpis" id="kpis"></div>
  <div class="grid cols">
    <div class="card"><h2>Services</h2><div id="services"></div></div>
    <div class="card"><h2>Hosts &amp; findings</h2><div id="hosts"></div></div>
    <div class="card">
      <h2>Needs a human &mdash; open actions</h2>
      <div id="actions"></div>
      <div class="muted" style="margin-top:8px;font-size:11px">The code is in the approval request (chat or the controller's console). In the compose stack prefix commands with <code>docker compose exec labxdr</code>. This page never executes anything.</div>
    </div>
    <div class="card"><h2>CVE watchlist</h2><div id="cve"></div></div>
  </div>
  <div class="grid cols">
    <div class="card" style="grid-column:1/-1">
      <h2>Event feed <span class="muted" id="evcount"></span></h2>
      <div class="filters" id="evfilters"></div>
      <div class="scroll tbl"><table class="stack"><thead><tr><th>time (UTC)</th><th>source</th><th>type</th><th>host</th><th>sev</th><th>subject</th></tr></thead><tbody id="events"></tbody></table></div>
    </div>
  </div>
  <div class="grid cols">
    <div class="card" style="grid-column:1/-1">
      <h2>XDR activity log</h2>
      <div class="scroll tbl"><table class="stack"><thead><tr><th>time (UTC)</th><th>host</th><th>sev</th><th>kind</th><th>message</th></tr></thead><tbody id="activity"></tbody></table></div>
    </div>
  </div>
</main>
<footer>lab-dashboard &middot; aggregates the spool, the XDR read API and cve-intel &middot; metrics in <a id="graflink" target="_blank" rel="noopener">Grafana</a>, or <code>/metrics</code>.</footer>
<script>
"use strict";
const TOKEN = new URLSearchParams(location.search).get("token") || "";
const H = TOKEN ? {"X-Dashboard-Token": TOKEN} : {};
const $ = id => document.getElementById(id);
const esc = s => String(s==null?"":s).replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
// "2026-11-28T08:24:24.123Z" -> date (hidden on phones) + time
const when = ts => { const t = String(ts||"").replace("Z","").split(/[T ]/); return `<span class="d">${esc(t[0]||"")} </span>${esc((t[1]||"").slice(0,8))}`; };
let evFilter = "";
let refreshMs = 20000, timer = null;

async function getJSON(path){
  const r = await fetch(path, {headers:H, cache:"no-store"});
  if(!r.ok) throw new Error("HTTP "+r.status);
  return r.json();
}
function live(ok){ $("livedot").className="dot "+(ok?"ok":"down"); $("livetxt").textContent = ok?"live":"stale"; }

function kpi(n,label,cls){ return `<div class="kpi ${cls||''}"><div class="n">${esc(n)}</div><div class="l">${esc(label)}</div></div>`; }

function renderOverview(o){
  const h = o.headline||{};
  const f = h.findings||{};
  $("kpis").innerHTML = [
    kpi(`${h.services_up||0}/${h.services_total||0}`, "services up", (h.services_total && h.services_up<h.services_total)?"warn":""),
    kpi(h.hosts_total||0, h.agents_silent ? `hosts · ${h.agents_silent} agent${h.agents_silent===1?'':'s'} silent` : "hosts", h.agents_silent ? "warn" : ""),
    kpi(f.HIGH||0, "HIGH findings", (f.HIGH>0)?"alarm":""),
    kpi(f.MED||0, "MED findings", (f.MED>0)?"warn":""),
    kpi(h.awaiting_approval||0, "awaiting approval", (h.awaiting_approval>0)?"warn":""),
    kpi(h.open_actions||0, "open actions"),
  ].join("");

  // services
  const svc = (o.services&&o.services.items)||[];
  $("services").innerHTML = svc.length ? svc.map(s=>{
    const cls = s.up===true?"ok":(s.up===false?"down":"unknown");
    const meta = s.up===true?`${s.ms}ms`:(s.error||(s.up===false?"down":"?"));
    const nm = s.url ? `<a href="${esc(s.url)}" target="_blank" rel="noopener">${esc(s.name)}</a>` : esc(s.name);
    return `<div class="svc"><span class="dot ${cls}"></span><span class="nm">${nm}</span><span class="meta">${esc(meta)}</span></div>`;
  }).join("") : `<div class="empty">no services configured</div>`;

  // hosts
  const xdr = o.xdr||{};
  if(xdr.available && xdr.hosts){
    const hosts = Object.entries(xdr.hosts).sort((a,b)=>a[0]<b[0]?-1:1);
    $("hosts").innerHTML = hosts.length ? hosts.map(([name,hs])=>{
      const fc = hs.findings||{};
      const badges = ["HIGH","MED","LOW"].filter(s=>fc[s]).map(s=>`<span class="badge sev-${s}">${s} ${fc[s]}</span>`).join(" ") || `<span class="muted">clean</span>`;
      const age = s => s==null ? "never" : s<120 ? `${s}s` : s<7200 ? `${Math.round(s/60)}m` : s<172800 ? `${Math.round(s/3600)}h` : `${Math.round(s/86400)}d`;
      const agent = !hs.has_agent ? `<span class="pill">report-only</span>`
        : hs.silent ? `<span class="pill err" title="the agent stopped polling the XDR">silent ${esc(age(hs.last_seen_age))}</span>`
        : `<span class="pill" title="last poll ${esc(age(hs.last_seen_age))} ago">agent</span>`;
      const bk = hs.backup ? Object.entries(hs.backup.modes).map(([m,b])=>{
        const label = {claude:"Claude",full:"full",desktop:"desktop"}[m]||m;
        if(!b.scheduled) return `<span class="pill" title="${esc(hs.backup.ready?"waiting for your approval in chat":(hs.backup.why||"the agent cannot schedule it yet"))}">💾 ${esc(label)}: pending</span>`;
        if(!b.on) return `<span class="pill" title="switched off: removal waits for your approval">💾 ${esc(label)}: removing</span>`;
        if(b.last_ok===false) return `<span class="pill err" title="${esc(b.note||"last run failed")}">💾 ${esc(label)} failed ${esc(age(b.age))} ago</span>`;
        if(b.last_ok===true) return `<span class="pill" title="last run ok">💾 ${esc(label)} ${esc(age(b.age))} ago</span>`;
        return `<span class="pill" title="scheduled, no run reported yet">💾 ${esc(label)}: scheduled</span>`;
      }).join(" ") : "";
      return `<div class="host"><span class="hn">${esc(name)}</span>${agent} ${badges}${bk?" "+bk:""}</div>`;
    }).join("") : `<div class="empty">no hosts yet</div>`;
  } else {
    $("hosts").innerHTML = `<div class="empty">XDR read API ${esc(xdr.error||"unavailable")}</div>`;
  }

  // actions: what each one is, and what to do about it in its state (the page itself never acts)
  if(xdr.available){
    const acts = (xdr.open_actions||[]);
    const what = a => {
      if(a.verify==='still_present') return `<span class="err">executed, but the finding is still there: look at it by hand</span>`;
      switch(a.state){
        case "awaiting": case "new": return `approve in chat (✅/❌) or <code>lab-xdr approve ${esc(a.id)} --code &hellip;</code>`;
        case "expired": return `request expired unanswered: it is asked again`;
        case "manual": return `no safe automatic fix: do it by hand`;
        case "approved": case "dispatched": return `approved: waiting for the host's agent`;
        default: return esc(a.state);
      }
    };
    $("actions").innerHTML = acts.length ? `<div class="tbl"><table class="stack"><thead><tr><th>sev</th><th>host</th><th>action / finding</th><th>next step</th></tr></thead><tbody>`+
      acts.slice(0,40).map(a=>`<tr><td><span class="badge sev-${esc(a.severity||'INFO')}">${esc(a.severity||'?')}</span></td><td>${esc(a.host)}</td>`+
        `<td class="wide"><span class="mono">t${esc(a.tier)} ${esc(a.verb)}</span> <span class="pill">${esc(a.id)}</span><div class="muted">${esc(a.finding||'')}</div></td>`+
        `<td class="wide">${what(a)}</td></tr>`).join("")+
      `</tbody></table></div>`+(acts.length>40?`<div class="muted">and ${acts.length-40} more: <code>lab-xdr actions</code></div>`:"") :
      `<div class="empty">nothing waiting &mdash; nothing to approve</div>`;
  } else {
    $("actions").innerHTML = `<div class="empty">XDR read API ${esc(xdr.error||"unavailable")}</div>`;
  }

  // cve
  const c = o.cve||{};
  if(!c.enabled){ $("cve").innerHTML = `<div class="empty">cve-intel view disabled (set cve.enabled + a token)</div>`; }
  else if(!c.available){ $("cve").innerHTML = `<div class="empty err">cve-intel ${esc(c.error||"unavailable")}</div>`; }
  else {
    const tiers = Object.entries(c.by_tier||{}).sort();
    $("cve").innerHTML = `<div class="kpi" style="margin-bottom:10px"><div class="n">${esc(c.watched_total||0)}</div><div class="l">watched vulnerabilities</div></div>`+
      (tiers.length?`<table><tbody>`+tiers.map(([t,n])=>`<tr><td class="mono">${esc(t)}</td><td>${esc(n)}</td></tr>`).join("")+`</tbody></table>`:`<div class="empty">none in the latest page</div>`);
  }

  $("genat").textContent = "updated " + (o.generated_at||"").replace("T"," ").replace("Z"," UTC");
  if(o.refresh_seconds > 0){ refreshMs = Math.max(5000, o.refresh_seconds*1000); }
}

function renderEvents(d){
  const evs = (d.events||[]);
  $("evcount").textContent = d.stats ? `(${d.stats.total_scanned} in ${d.stats.days}d)` : "";
  // filter chips from the sources present
  const srcs = {};
  Object.keys((d.stats&&d.stats.by_source_type)||{}).forEach(k=>{ srcs[k.split("|")[0]]=1; });
  const chips = ["", ...Object.keys(srcs).sort()];
  $("evfilters").innerHTML = chips.map(s=>`<button data-s="${esc(s)}" class="${evFilter===s?'on':''}">${esc(s||'all')}</button>`).join("");
  $("evfilters").querySelectorAll("button").forEach(b=>b.onclick=()=>{ evFilter=b.dataset.s; renderEvents(d); });
  const shown = evFilter ? evs.filter(e=>e.source===evFilter) : evs;
  $("events").innerHTML = shown.length ? shown.map(e=>`<tr><td class="mono">${when(e.ts)}</td><td>${esc(e.source)}</td><td class="mono">${esc(e.type)}</td><td>${esc(e.host||'-')}</td><td>${e.severity?`<span class="badge sev-${esc(e.severity)}">${esc(e.severity)}</span>`:''}</td><td class="wide">${esc(e.subject||'')}</td></tr>`).join("") : `<tr><td colspan="6" class="empty">${d.available===false?'no spool found':'no events'}</td></tr>`;
}

function renderActivity(d){
  const rows = (d.rows||[]);
  $("activity").innerHTML = rows.length ? rows.slice().reverse().map(r=>`<tr><td class="mono">${when(r.ts)}</td><td>${esc(r.host)}</td><td>${r.severity?`<span class="badge sev-${esc(r.severity)}">${esc(r.severity)}</span>`:''}</td><td class="mono">${esc(r.kind)}</td><td class="wide">${esc(r.msg)}</td></tr>`).join("") : `<tr><td colspan="5" class="empty">${d.available===false?'XDR activity unavailable':'nothing logged yet'}</td></tr>`;
}

async function tick(){
  // Each section degrades on its own: one failing endpoint must never blank the whole page.
  const [o, ev, act] = await Promise.all([
    getJSON("api/overview").catch(()=>null),
    getJSON("api/events?n="+300).catch(()=>({available:false,events:[],stats:null})),
    getJSON("api/activity?n=200").catch(()=>({available:false,rows:[]})),
  ]);
  try{
    if(o){
      renderOverview(o);
      // point the Grafana footer link at whatever grafana tile we found
      const g = ((o.services&&o.services.items)||[]).find(s=>s.kind==="grafana");
      if(g&&g.url){ $("graflink").href=g.url; }
    }
    renderEvents(ev); renderActivity(act);
    live(!!o);
  }catch(e){ live(false); }
  clearTimeout(timer); timer=setTimeout(tick, refreshMs);
}
tick();
</script>
</body>
</html>
"""
