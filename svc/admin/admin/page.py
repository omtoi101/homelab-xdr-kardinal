"""The lab console's single page (svc/admin): status, hosts (and one page per host), needs-you (security fixes), lab changes (what you switched here), activity, security (findings,
CVEs from cve-intel, cve-intel's sources), backups, services, settings, audit log. No build step and no external assets;
every dynamic value goes through esc(). The Content-Security-Policy allows only this page's own nonce'd script and
style: no inline handlers (clicks are delegated from data-act) and no inline style attributes (bars are SVG). Every
icon carries the .ico class (a fixed size). Anything with a hover state or a pointer leads somewhere. Graphs are not
drawn here: each host links to its Grafana dashboard. The assistant's panel is chatpage.py."""
from . import chatpage

HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>lab console</title>
<style nonce="__NONCE__">
:root{color-scheme:dark;--bg:#0e1117;--surface:#151a22;--fg:#e8ebf1;--fg2:#b3bccb;--mut:#8590a3;--line:rgba(255,255,255,.08);
  --acc:#7aa2ff;--acc-bg:rgba(122,162,255,.12);--ok:#4cc38a;--ok-bg:rgba(76,195,138,.12);--warn:#e7b04a;--warn-bg:rgba(231,176,74,.12);
  --bad:#f0666a;--bad-bg:rgba(240,102,106,.12);--chip:rgba(255,255,255,.06);--hover:rgba(255,255,255,.035);--shadow:none;--on-acc:#0e1117}
/* dark by default; light only when chosen (the theme button, remembered in this browser) */
:root[data-theme=light]{color-scheme:light;--bg:#f5f6f8;--surface:#fff;--fg:#151a24;--fg2:#4a5468;--mut:#596478;--line:#e4e7ec;--acc:#2b56d4;--acc-bg:#eaf0ff;
  --ok:#0f6b3d;--ok-bg:#e7f6ee;--warn:#8a5005;--warn-bg:#fdf3e2;--bad:#b52a28;--bad-bg:#fdecec;--chip:#eef1f5;--hover:#f3f5f8;--shadow:0 1px 2px rgba(16,24,40,.06);--on-acc:#fff}
*{box-sizing:border-box}html,body{height:100%}
body{margin:0;font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--fg)}
a{color:var(--acc);text-decoration:none}a:hover{text-decoration:underline}
/* keyboard: every control shows where the focus is; the page heading takes it after a page change, without a ring */
a:focus-visible,button:focus-visible,summary:focus-visible,[tabindex]:focus-visible{outline:2px solid var(--acc)!important;outline-offset:2px}h1:focus{outline:0!important}
.sr{position:absolute!important;width:1px;height:1px;margin:-1px;padding:0;overflow:hidden;clip-path:inset(50%);white-space:nowrap;border:0}
button.skip{position:fixed;left:12px;top:-60px;z-index:40}button.skip:focus{top:10px}
p .lnk,p a,li .lnk,.msg .lnk,.msg a,.who .lnk{text-decoration:underline;text-underline-offset:2px}
svg.ico{width:16px;height:16px;flex:none;vertical-align:-3px}
.shell{display:flex;min-height:100vh}
aside{width:236px;flex:none;background:var(--surface);border-right:1px solid var(--line);display:flex;flex-direction:column;position:sticky;top:0;height:100vh}
.brand{height:56px;display:flex;align-items:center;gap:10px;padding:0 18px;border-bottom:1px solid var(--line);font-weight:650}
.brand svg.ico{width:22px;height:22px;color:var(--acc)}
aside nav{flex:1;overflow-y:auto;padding:10px}
.sect{padding:14px 10px 4px;font-size:11px;font-weight:600;color:var(--mut);text-transform:uppercase;letter-spacing:.06em}
.nl{display:flex;align-items:center;gap:10px;width:100%;padding:7px 10px;border:0;border-radius:8px;background:none;color:var(--fg2);font:inherit;cursor:pointer;text-align:left}
.nl:hover{background:var(--chip);color:var(--fg);text-decoration:none}.nl.on{background:var(--acc-bg);color:var(--acc);font-weight:600}
.nl .cnt{margin-left:auto;font-size:11px;padding:0 7px;border-radius:999px;background:var(--bad-bg);color:var(--bad);font-weight:600;font-variant-numeric:tabular-nums}
.nl .ext{margin-left:auto;opacity:.5}.nl>span:not(.cnt):not(.ext){min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.me{padding:12px 16px;border-top:1px solid var(--line);font-size:12px;color:var(--mut);display:flex;align-items:center;gap:8px;justify-content:space-between}
.me span{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.main{flex:1;min-width:0;display:flex;flex-direction:column}
.top{height:56px;display:flex;align-items:center;gap:12px;padding:0 24px;background:var(--surface);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:5}
.top h1{font-size:16px;margin:0;font-weight:650;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.sp{flex:1}
.crumb{color:var(--mut);font-weight:500}
.live{font-size:12px;color:var(--mut);display:flex;align-items:center;gap:6px;white-space:nowrap}.dot{width:7px;height:7px;border-radius:50%;background:var(--ok)}
.content{padding:20px 24px 40px;max-width:1440px;width:100%}
.card{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:16px;box-shadow:var(--shadow);min-width:0}
.card h2,.card h3.ch{font-size:14px;color:var(--fg);text-transform:none;letter-spacing:0;margin:0 0 12px;font-weight:650;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.card h2 .who,.card h3.ch .who{font-weight:400}
.card>p:first-of-type{margin-top:0}
h3,h2.grp{font-size:11px;font-weight:700;margin:18px 0 8px;color:var(--mut);text-transform:uppercase;letter-spacing:.06em}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:16px}
.kpi{display:block;width:100%;text-align:left;font:inherit;color:inherit;background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:14px 16px;box-shadow:var(--shadow)}
.kpi span{display:block;color:var(--mut);font-size:12px;font-weight:500}.kpi b{display:block;font-size:26px;font-weight:700;margin-top:4px;font-variant-numeric:tabular-nums}
.kpi small{color:var(--mut);font-size:12px}.kpi.ok b{color:var(--ok)}.kpi.warn b{color:var(--warn)}.kpi.bad b{color:var(--bad)}
button.kpi{cursor:pointer}button.kpi:hover,button.kpi:focus-visible{border-color:var(--acc)}button.kpi small::after{content:" →";color:var(--acc)}
.hosts{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:12px}
.host{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:14px;box-shadow:var(--shadow);min-width:0}
.host.down{border-color:var(--bad)}.hh{display:flex;align-items:center;gap:8px;margin-bottom:10px}.hh b{font-size:15px}
.click{cursor:pointer}.host.click:hover,.host.click:focus-visible{border-color:var(--acc)}
tr.click:hover td,tr.click:focus-visible td{background:var(--hover)}tr.hl td{background:var(--acc-bg)}
.m{display:grid;grid-template-columns:62px 1fr 52px;align-items:center;gap:8px;margin:5px 0;font-size:12px;color:var(--fg2)}
.m .v{text-align:right;font-variant-numeric:tabular-nums;color:var(--fg)}
svg.bar{width:100%;height:6px;display:block}svg.bar .bg{fill:var(--chip)}svg.bar .ok{fill:var(--ok)}svg.bar .warn{fill:var(--warn)}svg.bar .bad{fill:var(--bad)}
.temps{display:flex;gap:6px;flex-wrap:wrap;margin:8px 0}.hf{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px;align-items:center}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
td{overflow-wrap:break-word}td.mono{word-break:break-all}tbody tr:last-child td{border-bottom:0}
th{color:var(--mut);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.04em;position:sticky;top:0;background:var(--surface);z-index:1;white-space:nowrap}
th.n,td.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
th button.srt{all:unset;cursor:pointer;display:inline-flex;gap:4px;align-items:center}th button.srt:hover{color:var(--fg)}
th button.srt::after{content:"↕";opacity:.35}th.asc button.srt::after{content:"↑";opacity:1}th.desc button.srt::after{content:"↓";opacity:1}
.wrap{overflow-x:auto;min-width:0}.wrap.tall{max-height:68vh;overflow:auto;border:1px solid var(--line);border-radius:10px}
.wrap.tall table{font-size:13px}
.pill{display:inline-flex;align-items:center;gap:5px;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:500;background:var(--chip);color:var(--fg2);white-space:nowrap;border:0;font-family:inherit;line-height:1.5}
.pill::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor;opacity:.8}
.pill.ok{background:var(--ok-bg);color:var(--ok)}.pill.warn{background:var(--warn-bg);color:var(--warn)}.pill.bad{background:var(--bad-bg);color:var(--bad)}.pill.mut::before{display:none}
.pill.acc{background:var(--acc-bg);color:var(--acc)}
button.pill{cursor:pointer}button.pill:hover,button.pill:focus-visible{outline:1px solid currentColor}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}.who{color:var(--mut);font-size:12px}.nw{white-space:nowrap}
button.b{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line);background:var(--surface);color:var(--fg);padding:6px 12px;border-radius:8px;cursor:pointer;font:inherit;font-size:13px;white-space:nowrap}
button.b:hover{border-color:var(--acc)}button.b.pri{background:var(--acc);border-color:var(--acc);color:var(--on-acc)}button.b.dan{color:var(--bad)}button.b:disabled{opacity:.45;cursor:not-allowed}
details{margin:10px 0}summary{cursor:pointer;min-height:24px}details dl.kv{margin:6px 0}button.b.sm{padding:3px 9px;font-size:12px}.who.sub{margin:-2px 0 6px 70px}button.b.menu{display:none}
.card p,.card li,.card dd,.msg{overflow-wrap:anywhere}td.fix{min-width:180px}
a.b{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line);padding:6px 12px;border-radius:8px;font-size:13px;color:var(--fg);white-space:nowrap}a.b:hover{border-color:var(--acc);text-decoration:none}
button.lnk{all:unset;color:var(--acc);cursor:pointer}button.rowb{all:unset;cursor:pointer;color:inherit}button.lnk:hover{text-decoration:underline}
input,select,textarea{font:inherit;font-size:13px;color:var(--fg);background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:6px 10px;max-width:100%}
input:focus,select:focus,textarea:focus{outline:2px solid var(--acc);outline-offset:-1px;border-color:var(--acc)}textarea{width:100%;min-height:160px}
input.bad{border-color:var(--bad)}input.search{width:240px}
.tools{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:12px}.tools .sp{min-width:8px}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:9px;padding:2px;background:var(--bg);gap:2px;flex-wrap:wrap}
.seg button{border:0;background:none;color:var(--fg2);padding:5px 12px;border-radius:7px;font:inherit;font-size:13px;cursor:pointer}
.seg button:hover{color:var(--fg)}.seg button.on{background:var(--surface);color:var(--fg);font-weight:600;box-shadow:var(--shadow)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:10px}.field.wide{grid-column:1/-1}
ol.order{list-style:none;margin:6px 0;padding:0;display:grid;gap:6px}ol.order li{display:flex;flex-wrap:wrap;align-items:center;gap:8px;border:1px solid var(--line);border-radius:8px;padding:6px 8px}
ol.order li.off{opacity:.55}ol.order li .why{flex-basis:100%;overflow-wrap:anywhere}section>p.who{margin:-4px 0 8px}.field{border:1px solid var(--line);border-radius:10px;padding:10px;min-width:0}
.field label{display:block;font-weight:600;margin-bottom:4px}.field small{color:var(--mut);display:block;margin-top:4px}.field .src{float:right;font-size:11px}.field.changed{border-color:var(--acc)}
.field input:not([type=checkbox]),.field select{width:100%}
.msg{padding:9px 12px;border-radius:8px;margin:8px 0;background:var(--chip)}.msg.err{background:var(--bad-bg);color:var(--bad)}.msg.ok{background:var(--ok-bg);color:var(--ok)}.msg.warn{background:var(--warn-bg);color:var(--warn)}
pre.logs{max-height:520px;overflow:auto;background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:8px;white-space:pre-wrap;word-break:break-all;margin:0}
pre.logs+.row{margin:8px 0 12px}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.hide{display:none!important}.cols{display:grid;grid-template-columns:1fr 1fr;gap:16px}.cols>*{min-width:0}
.empty{padding:22px;text-align:center;color:var(--mut)}.skel{height:84px;border-radius:12px;background:linear-gradient(90deg,var(--chip),var(--line),var(--chip));background-size:200% 100%;animation:sk 1.2s infinite}
@keyframes sk{to{background-position:-200% 0}}.diff td:nth-child(2){color:var(--bad)}.diff td:nth-child(3){color:var(--ok)}
.flash{animation:fl 1.6s ease-out}@keyframes fl{from{box-shadow:0 0 0 3px var(--acc)}to{box-shadow:0 0 0 0 transparent}}
.bar-actions{position:sticky;bottom:0;background:var(--surface);border-top:1px solid var(--line);margin:16px -16px -16px;padding:12px 16px;border-radius:0 0 12px 12px}
div.sub{border-top:1px solid var(--line);padding:8px 0;margin-top:6px}ol.steps{margin:6px 0 0 20px;padding:0}ol.steps li{margin:3px 0;overflow-wrap:anywhere}
.bx{display:grid;grid-template-columns:minmax(240px,36%) 1fr;border:1px solid var(--line);border-radius:10px;overflow:hidden;min-height:56vh}
.hacts{display:flex;flex-direction:column;align-items:flex-end;gap:4px;white-space:nowrap}
.bktop{table-layout:fixed;width:100%}.bktop td{padding-left:6px;padding-right:6px}.bktop .bkname{width:42%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bktop td.n{width:5.5em}.bktop td.nw:last-child{width:6.5em;text-align:right}.bktop .bkbar{min-width:2em}
.bxt{border-right:1px solid var(--line);overflow:auto;max-height:72vh;padding:4px 0;font-size:13px;background:var(--bg)}
.bxt .tr{display:flex;align-items:center;gap:4px;height:24px;padding-right:8px;cursor:pointer;white-space:nowrap;color:var(--fg2);outline:0;user-select:none}
.bxt .tr:hover{background:var(--hover)}.bxt .tr.on{background:var(--acc-bg);color:var(--fg)}.bxt .tr.on:focus{box-shadow:inset 0 0 0 1px var(--acc)}
.bxt .tw{width:16px;flex:none;display:inline-flex;justify-content:center;transition:transform .1s}.bxt .tw .ico{width:12px;height:12px}
.bxt .tr[aria-expanded=true]>.tw{transform:rotate(90deg)}.bxt .tr>.ico{width:16px;height:16px;flex:none}
.bxt .lb{overflow:hidden;text-overflow:ellipsis}.bxt .meta{margin-left:auto;color:var(--mut);font-size:11px;padding-left:10px;font-variant-numeric:tabular-nums}
.d0{padding-left:4px}.d1{padding-left:14px}.d2{padding-left:24px}.d3{padding-left:34px}.d4{padding-left:44px}.d5{padding-left:54px}.d6{padding-left:64px}
.d7{padding-left:74px}.d8{padding-left:84px}.d9{padding-left:94px}.d10{padding-left:104px}.d11{padding-left:114px}.d12{padding-left:124px}.d13{padding-left:134px}
.d14{padding-left:144px}.d15{padding-left:154px}.d16{padding-left:164px}.d17{padding-left:174px}.d18{padding-left:184px}.d19{padding-left:194px}.d20{padding-left:204px}
.bxp{overflow:auto;max-height:72vh;padding:10px 14px;min-width:0}.bxp td .ico{width:15px;height:15px;vertical-align:-3px}
.crumbs{display:flex;flex-wrap:wrap;gap:4px;align-items:center;font-size:13px;margin-bottom:10px}
.ico.fo{color:#d9a54a}.ico.fi{color:var(--mut)}.ico.rp{color:var(--acc)}.ico.sn{color:var(--ok)}.ico.tg{color:var(--warn)}
@media(max-width:800px){.bx{grid-template-columns:1fr}.bxt{max-height:42vh;border-right:0;border-bottom:1px solid var(--line)}}
dl.kv{display:grid;grid-template-columns:max-content 1fr;gap:6px 16px;margin:0 0 10px}dl.kv dt{color:var(--mut);font-size:12px}dl.kv dd{margin:0;overflow-wrap:anywhere}
.desc{white-space:pre-wrap;line-height:1.55}
.pager{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:12px;flex-wrap:wrap}
.login{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px}
.lcard{width:100%;max-width:380px;background:var(--surface);border:1px solid var(--line);border-radius:16px;padding:28px;box-shadow:0 8px 30px rgba(16,24,40,.08)}
.lcard h1{margin:16px 0 2px;font-size:20px}.lcard label{display:block;font-size:13px;font-weight:600;margin-top:14px}.lcard input{width:100%;margin-top:6px;padding:9px 12px}
.lcard .b.pri{width:100%;margin-top:18px;padding:9px;justify-content:center}.lcard .brand{border:0;padding:0;height:auto}
.scrim{display:none}
@media(max-width:900px){aside{position:fixed;left:-260px;z-index:20;visibility:hidden;transition:left .15s,visibility .15s}body.navopen aside{left:0;visibility:visible;transition:left .15s}td .lnk,td a,td .rowb{display:inline-block;min-width:24px;min-height:24px;line-height:24px}
  body.navopen .scrim{display:block;position:fixed;inset:0;background:rgba(0,0,0,.35);z-index:15}
  button.b.menu{display:inline-flex}.content{padding:16px}.top{padding:0 16px}.cols{grid-template-columns:1fr}.hosts{grid-template-columns:1fr}
  .wrap table:not(.diff),.wrap table:not(.diff) tbody,.wrap table:not(.diff) tr,.wrap table:not(.diff) td{display:block;width:100%}
  .wrap table:not(.diff) thead{display:none}.wrap table:not(.diff) tr{padding:8px 2px;border-bottom:1px solid var(--line)}.wrap table:not(.diff) tbody tr:last-child{border-bottom:0}
  .wrap table:not(.diff) td{border:0;padding:2px 6px;text-align:left!important;white-space:normal}.wrap table:not(.diff) tr.hide{display:none}
  .wrap table:not(.diff) td[data-l]::before{content:attr(data-l) " ";color:var(--mut);font-size:11px;text-transform:uppercase;letter-spacing:.04em}
  .wrap.tall{max-height:none;border:0}input.search{width:100%}.tools>*{flex:1 1 auto}.grid{grid-template-columns:1fr}.live #updated{display:none}}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms!important;animation-iteration-count:1!important;transition:none!important;scroll-behavior:auto!important}}
/*CHAT_CSS*/</style></head><body>
<main id="login" class="login hide"><div class="lcard">
  <div class="brand" id="lbrand"></div>
  <h1>Sign in</h1><p class="who">Your lab: hosts, security, backups and services in one place.</p>
  <form id="lf"><div id="lf_user"><label>Username<input id="usr" autocomplete="username" value="admin" maxlength="40"></label>
  <label>Password<input id="pwd" type="password" autocomplete="current-password"></label></div>
  <div id="lf_tok" class="hide"><label>Access token<input id="tok" type="password" autocomplete="off"></label>
  <label>Your name, for the audit log (optional)<input id="nm" maxlength="40"></label></div>
  <button class="b pri" type="submit">Sign in</button></form>
  <div id="lerr" role="alert"></div>
  <p class="who"><button class="lnk" data-act="usetoken" id="tokswitch">Use an access token instead</button><br>The admin password is in deploy/secrets/admin_password on the stack host.</p>
</div></main>
<div id="app" class="shell hide"><button class="b pri skip" data-act="skip">Skip to the page</button>
<aside id="side" aria-label="Console"><div class="brand" id="abrand"></div><nav id="nav" aria-label="Pages"></nav>
<div class="me"><span id="who"></span><button class="b sm" data-act="theme" id="themebtn">Light</button><button class="b sm" data-act="logout">Sign out</button></div></aside>
<div class="scrim" data-act="nav"></div>
<div class="main"><header class="top"><button class="b menu" data-act="nav" aria-label="Menu" aria-expanded="false" aria-controls="side" id="menubtn"></button><h1 id="title" tabindex="-1">Status</h1><span class="sp"></span>
<span class="live"><span class="dot"></span><span id="updated">live</span></span><!--CHAT_BUTTON--></header><main id="main" class="content" tabindex="-1"></main></div>
<div id="say" class="sr" role="status" aria-live="polite"></div>
<!--CHAT_PANEL--></div>
<script nonce="__NONCE__">
"use strict";
const $=id=>document.getElementById(id);
const esc=v=>String(v==null?"":v).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const P={"plus":'<path d="M12 5v14M5 12h14"/>',"status":'<path d="M3 12h4l3-8 4 16 3-8h4"/>',"hosts":'<rect x="3" y="4" width="18" height="6" rx="1"/><rect x="3" y="14" width="18" height="6" rx="1"/><path d="M7 7h.01M7 17h.01"/>',
  "actions":'<path d="M9 11l3 3 8-8"/><path d="M20 12v7a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h9"/>',"backups":'<path d="M4 7h16v13H4z"/><path d="M8 7V4h8v3M9 13h6"/>',
  "activity":'<path d="M4 6h16M4 12h16M4 18h10"/>',"security":'<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/>',"services":'<rect x="4" y="4" width="16" height="16" rx="2"/><path d="M4 10h16M10 10v10"/>',
  "settings":'<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M4.9 19.1L7 17M17 7l2.1-2.1"/>',
  "audit":'<path d="M6 3h9l3 3v15H6z"/><path d="M9 10h6M9 14h6M9 18h4"/>',"graph":'<path d="M3 3v18h18"/><path d="M7 15l4-4 3 3 5-6"/>',"menu":'<path d="M4 6h16M4 12h16M4 18h16"/>',
  "logo":'<path d="M12 2l9 5v10l-9 5-9-5V7z"/><path d="M12 22V12M21 7l-9 5-9-5"/>',"alert":'<path d="M12 3l10 18H2z"/><path d="M12 10v4M12 18h.01"/>',
  "bug":'<rect x="7" y="7" width="10" height="13" rx="5"/><path d="M12 7V4M4 13h3M17 13h3M5 7l3 2M19 7l-3 2M5 19l3-2M19 19l-3-2"/>',"ext":'<path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>',
  "changes":'<path d="M4 7h10M18 7h2M4 17h2M10 17h10"/><circle cx="16" cy="7" r="2"/><circle cx="8" cy="17" r="2"/>',
  "back":'<path d="M15 18l-6-6 6-6"/>',"fix":'<path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.5 2.5-2.4-.6-.6-2.4z"/>',"search":'<circle cx="11" cy="11" r="7"/><path d="M20 20l-4-4"/>',"code":'<path d="M16 18l6-6-6-6M8 6l-6 6 6 6"/>',"db":'<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>'};
const ico=n=>P[n]?`<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${P[n]}</svg>`:"";
$("lbrand").innerHTML=$("abrand").innerHTML=ico("logo")+"<span>lab console</span>";$("menubtn").innerHTML=ico("menu");
// dark by default; light only when chosen here
const THEME=()=>{let t="dark";try{t=localStorage.getItem("lab-theme")==="light"?"light":"dark";}catch(e){}
  if(t==="light")document.documentElement.dataset.theme="light";else delete document.documentElement.dataset.theme;
  const b=$("themebtn");if(b){b.textContent=t==="light"?"Dark":"Light";b.setAttribute("aria-label",(t==="light"?"Dark":"Light")+" theme");}};THEME();
let S={role:null,csrf:null,tab:"overview",arg:"",ov:null,cfg:null,edits:{},logs:{},af:{},q:{},sort:{},ff:{},cq:{watched:"true"},sec:"findings",st:"labxdr",open:{}};
const NAV=[["Monitor",[["overview","Status","status"],["hosts","Hosts","hosts"],["addclient","Add client","plus"],["resources","Resources","db"],["attack","ATT&CK","security"],["actions","Needs you","actions"],["fixes","Fixes (AI)","fix"],["activity","Activity","activity"],["security","Security","security"]]],
  ["Manage",[["changes","Lab changes","changes"],["backups","Backups","backups"],["coding","Coding (T3)","code"],["services","Services","services"],["settings","Settings","settings"],["audit","Audit log","audit"]]]];
const TITLES=Object.fromEntries(NAV.flatMap(([,xs])=>xs.map(([k,l])=>[k,l])));
const PARENT={host:"hosts",cve:"security"};
async function api(path,opt){
  opt=opt||{};const h={"Accept":"application/json"};
  if(opt.body!==undefined){h["Content-Type"]="application/json";if(S.csrf)h["X-CSRF-Token"]=S.csrf;}
  const r=await fetch(path,{method:opt.body!==undefined?"POST":"GET",headers:h,body:opt.body!==undefined?JSON.stringify(opt.body):undefined,credentials:"same-origin"});
  let d={};try{d=await r.json();}catch(e){}
  if(r.status===401&&path!=="/api/login"){showLogin();throw new Error("signed out");}
  return {status:r.status,ok:r.ok,data:d};
}
function showLogin(){$("app").classList.add("hide");$("login").classList.remove("hide");}
let LINKS=null,GRAFANA="";
function parseHash(){const [t,...rest]=(location.hash||"#overview").slice(1).split("/");const arg=decodeURIComponent(rest.join("/"));
  if(t==="security"&&["findings","cves","sources"].includes(arg)){S.tab="security";S.sec=arg;S.arg="";return;}
  S.tab=(TITLES[t]||PARENT[t])?t:"overview";S.arg=arg;}
function go(h){navOpen(false);S.moved=true;if(location.hash==="#"+h){render();return;}$("main").innerHTML=skel(4);location.hash=h;}
window.addEventListener("hashchange",e=>{if(!S.role)return;try{S.prev=new URL(e.oldURL).hash.slice(1);}catch(x){}S.moved=true;S.cveTitle="";parseHash();$("main").innerHTML=skel(4);nav();render();});
async function start(){
  const r=await fetch("/api/session",{credentials:"same-origin"});
  if(r.status!==200){showLogin();return;}
  const d=await r.json();S.role=d.role;S.csrf=d.csrf;GRAFANA=d.grafana||"";
  $("login").classList.add("hide");$("app").classList.remove("hide");$("who").textContent=d.who+" · "+d.role;$("who").title=$("who").textContent;
  if(!location.hash)try{history.replaceState(null,"","#overview");}catch(e){}
  parseHash();
  api("/api/links").then(x=>{LINKS=x.data||{};nav();});
  nav();render();chatInit();
}
function nav(){
  const hd=(S.lab&&S.lab.headline)||{},lab=hd.awaiting_lab||0,cur=PARENT[S.tab]||S.tab;
  const cnts={actions:[(hd.awaiting_approval||0)-lab,"waiting for your decision"],changes:[lab,"waiting for your approval"],fixes:[S.fxn||0,"AI fixes to review"]};
  const badge=k=>{const [n,t]=cnts[k]||[0];return n>0?`<span class="cnt" title="${n} ${t}">${n}<span class="sr"> ${t}</span></span>`:"";};
  let h=NAV.map(([sec,xs])=>`<div class="sect">${esc(sec)}</div>`+xs.map(([k,l,i])=>`<button class="nl ${k===cur?"on":""}" ${k===cur?'aria-current="page"':""} data-act="tab" data-tab="${k}">${ico(i)}<span>${esc(l)}</span>${badge(k)}</button>`).join("")).join("");
  const links=Object.entries(LINKS||{});
  if(links.length)h+=`<div class="sect">Graphs and tools</div>`+links.map(([t,u])=>`<a class="nl" href="${esc(u)}" target="_blank" rel="noopener">${ico("graph")}<span>${esc(t)}</span><span class="ext">${ico("ext")}</span><span class="sr"> (opens in a new tab)</span></a>`).join("");
  if(S.navh!==h){const f=$("nav").contains(document.activeElement)?fkey(document.activeElement):null;S.navh=h;$("nav").innerHTML=h;refocus($("nav"),f);}   // only when it changed: a keyboard user keeps their place
}
// Which control had the focus, so that redrawing the page (every 20 s, and after an action) gives it back.
const fkey=e=>!e||e===document.body?null:e.id?"#"+CSS.escape(e.id):e.dataset&&e.dataset.act?e.tagName+Object.entries(e.dataset).map(([k,v])=>`[data-${k.replace(/[A-Z]/g,c=>"-"+c.toLowerCase())}="${CSS.escape(v)}"]`).join(""):null;
function refocus(box,key){if(!key)return true;let e=null;try{e=box.querySelector(key);}catch(x){}if(e&&!e.disabled)e.focus({preventScroll:true});return !!e;}
function navOpen(on){document.body.classList.toggle("navopen",on);$("menubtn").setAttribute("aria-expanded",String(on));
  if(on){const e=document.querySelector("#nav .on")||document.querySelector("#nav .nl");if(e)e.focus();}}
document.addEventListener("keydown",ev=>{if(ev.key==="Escape"&&document.body.classList.contains("navopen")){navOpen(false);$("menubtn").focus();}});
$("lf").addEventListener("submit",async ev=>{ev.preventDefault();$("lerr").innerHTML="";
  const tokenMode=!$("lf_tok").classList.contains("hide");
  const body=tokenMode?{token:$("tok").value,name:$("nm").value}:{username:$("usr").value,password:$("pwd").value};
  const r=await api("/api/login",{body});
  if(!r.ok){$("lerr").innerHTML=`<div class="msg err">${esc(r.data.error||"sign-in failed")}</div>`;return;}
  $("tok").value="";$("pwd").value="";start();});
const admin=()=>S.role==="admin";
const pill=(t,cls)=>`<span class="pill ${cls||""}">${esc(t)}</span>`;
const vcls=v=>({"ok":"ok","starting":"warn","stopped":"bad","unhealthy":"bad","failing health check":"bad","not deployed":"mut","off":"mut","unknown":"warn"}[v]||"");
const mb=b=>b==null?"–":(b/1048576).toFixed(b>1073741824?0:1)+" MB";
const tsec=t=>{if(t==null||t==="")return null;if(typeof t==="number")return t;const v=Date.parse(String(t).replace(/(\.\d{3})\d+/,"$1"));return isNaN(v)?null:v/1000;};
const ago=t=>{t=tsec(t);if(t==null)return"–";const s=Math.max(0,Date.now()/1000-t);return s<90?Math.round(s)+" s ago":s<5400?Math.round(s/60)+" min ago":s<172800?Math.round(s/3600)+" h ago":Math.round(s/86400)+" d ago";};
const when=t=>{const s=tsec(t);if(s==null)return esc(t||"–");const d=new Date(s*1000);const o=d.getFullYear()===new Date().getFullYear()?{month:"short",day:"numeric",hour:"2-digit",minute:"2-digit"}:{year:"numeric",month:"short",day:"numeric"};
  return `<span class="nw" title="${esc(d.toLocaleString())}">${esc(d.toLocaleString([],o))}</span>`;};
const age=s=>s==null?"never":s<120?`${s}s`:s<7200?`${Math.round(s/60)}m`:s<172800?`${Math.round(s/3600)}h`:`${Math.round(s/86400)}d`;
const pct=v=>v==null?"–":Math.round(v*100)+"%";
const deg=v=>v==null?"–":Math.round(v)+"°C";
const lvl=(v,w,b)=>v==null?"":v>=b?"bad":v>=w?"warn":"ok";
const bar=(v,w,b)=>`<svg class="bar" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true"><rect class="bg" width="100" height="6" rx="3"/>${v==null?"":`<rect class="${lvl(v,w,b)}" width="${Math.max(2,Math.min(100,Math.round(v*100)))}" height="6" rx="3"/>`}</svg>`;
const skel=n=>`<div class="hosts">${"<div class='skel'></div>".repeat(n||3)}</div>`;
const gurl=h=>GRAFANA?`${GRAFANA}/d/lab-hosts?var-host=${encodeURIComponent(h)}`:"";
const glink=(h,cls)=>GRAFANA?`<a class="${cls||""}" href="${esc(gurl(h))}" target="_blank" rel="noopener">${ico("graph")} Graphs</a>`:"";
const sevCls=v=>v==="HIGH"||v==="CRITICAL"?"bad":v==="MED"||v==="MEDIUM"?"warn":"mut";
const sevPill=v=>pill(v||"?",sevCls(v));
const tierCls=t=>t==="P0"?"bad":t==="P1"?"warn":t==="P2"?"acc":"mut";
const CVE_IN=/\b(CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})\b/i;
const CVE_ALL=new RegExp(CVE_IN.source,"gi");
// Text with every CVE / GHSA id as a link to its page. ctx: the finding a fix belongs to, for older fixes that only
// said "see cve-intel" (cve-intel has no UI of its own: its data is the Security page).
const cveLinks=(t,ctx)=>{let h=esc(t||"");const m=(ctx||"").match(CVE_IN);if(m&&/see cve-intel/i.test(h))h=h.replace(/see cve-intel/i,"details: "+m[1]);
  return h.replace(CVE_ALL,x=>`<button class="lnk" data-act="cve" data-cve="${x.toUpperCase()}">${x}</button>`)
    .replace(/\bT(1\d{3})(?:\.(\d{3}))?\b/g,(x,a,b)=>`<a href="https://attack.mitre.org/techniques/T${a}/${b?b+"/":""}" target="_blank" rel="noopener" title="MITRE ATT&amp;CK ${x}">${x}</a>`);};
const kpi=(l,v,c,sub,act)=>act?`<button class="kpi ${c||""}" ${act}><span>${esc(l)}</span><b>${esc(v)}</b><small>${esc(sub||"open")}</small></button>`
  :`<div class="kpi ${c||""}"><span>${esc(l)}</span><b>${esc(v)}</b>${sub?`<small>${esc(sub)}</small>`:""}</div>`;
const emptyRow=(n,t)=>`<tr><td colspan="${n}" class="empty">${t}</td></tr>`;
// ---------- tables: search + sort, kept across the 20 s refresh
const th=(tid,label,i,num)=>`<th class="${num?"n":""}" data-th="${tid}:${i}"><button class="srt" data-act="sort" data-tid="${tid}" data-col="${i}" ${num?'data-num="1"':""}>${esc(label)}</button></th>`;
const search=(tid,ph)=>`<input class="search" type="search" data-q="${tid}" placeholder="${esc(ph||"Search…")}" aria-label="${esc(ph||"Search")}">`;
function applyTables(){
  document.querySelectorAll("input[data-q]").forEach(i=>{if(S.q[i.dataset.q]!=null&&i!==document.activeElement)i.value=S.q[i.dataset.q];filterT(i.dataset.q);});
  Object.keys(S.sort).forEach(sortT);
  document.querySelectorAll("#main tr.click[data-act]").forEach(rowButton);
  document.querySelectorAll("#main .wrap,#main pre.logs").forEach(w=>{if(w.scrollWidth>w.clientWidth+1||w.scrollHeight>w.clientHeight+1){w.tabIndex=0;w.setAttribute("role","region");
    const c=w.closest(".card"),t=c&&c.querySelector("h2,h3");w.setAttribute("aria-label",(t?t.textContent.trim().slice(0,60):"Table")+", scrollable");}});
}
// A clickable row stays a row (its cells keep their column names); its first cell becomes the button that opens it.
function rowButton(r){const c=r.cells&&r.cells[0];r.removeAttribute("tabindex");if(!c||c.querySelector("button,a"))return;
  const b=document.createElement("button");b.className="rowb";b.type="button";for(const k in r.dataset)if(k!=="r")b.dataset[k]=r.dataset[k];
  while(c.firstChild&&c.firstChild.nodeName!=="DIV")b.appendChild(c.firstChild);c.prepend(b);
  const more=[...r.cells].slice(1,3).map(x=>x.textContent.trim().replace(/\s+/g," ")).filter(Boolean).join(", ").slice(0,160);   // heard, not seen
  if(more){const x=document.createElement("span");x.className="sr";x.textContent=": "+more;b.appendChild(x);}
  if(r.dataset.act==="expand")b.setAttribute("aria-expanded",String(!!S.open[r.dataset.id]));}
function filterT(tid){const t=$(tid);if(!t)return;const q=(S.q[tid]||"").trim().toLowerCase();let n=0;
  if(t.tagName!=="TABLE"){t.querySelectorAll(".field[data-r]").forEach(f=>{const show=!q||f.textContent.toLowerCase().includes(q);f.classList.toggle("hide",!show);if(show)n++;});
    t.querySelectorAll("section[data-r]").forEach(sc=>sc.classList.toggle("hide",!sc.querySelector(".field:not(.hide)")));}
  else t.querySelectorAll("tbody>tr[data-r]").forEach(r=>{const show=!q||r.textContent.toLowerCase().includes(q);r.classList.toggle("hide",!show);if(show)n++;
    const d=r.nextElementSibling;if(d&&d.dataset.sub!==undefined)d.classList.toggle("hide",!show||!d.textContent.trim());});
  const e=document.querySelector(`[data-none="${tid}"]`);if(e)e.classList.toggle("hide",!(q&&!n));}
function sortT(tid){const t=$(tid),s=S.sort[tid];if(!t||!s)return;const tb=t.querySelector("tbody");if(!tb)return;
  t.querySelectorAll("th").forEach(h=>{h.classList.remove("asc","desc");h.removeAttribute("aria-sort");});const h=t.querySelector(`th[data-th="${tid}:${s.col}"]`);if(h){h.classList.add(s.dir>0?"asc":"desc");h.setAttribute("aria-sort",s.dir>0?"ascending":"descending");}
  const rows=[...tb.querySelectorAll(":scope>tr[data-r]")].map(r=>{const n=r.nextElementSibling;return [r,n&&n.dataset.sub!==undefined?n:null];});
  const key=r=>{const c=r.children[s.col];if(!c)return"";const v=c.dataset.v!==undefined?c.dataset.v:c.textContent.trim();if(s.num){const x=parseFloat(v);return isNaN(x)?-Infinity:x;}return v.toLowerCase();};
  rows.sort((a,b)=>{const x=key(a[0]),y=key(b[0]);return (x<y?-1:x>y?1:0)*s.dir;});rows.forEach(([r,n])=>{tb.appendChild(r);if(n)tb.appendChild(n);});}
document.addEventListener("input",ev=>{const t=ev.target;if(t.dataset&&t.dataset.q){S.q[t.dataset.q]=t.value;filterT(t.dataset.q);}
  if(t.dataset&&t.dataset.q==="fxq"){const v=t.value.trim().toLowerCase();document.querySelectorAll("[data-fxs]").forEach(c=>c.classList.toggle("hide",!!v&&!c.dataset.fxs.includes(v)));}});
// ---------- render
const busy=()=>{const a=document.activeElement;return (a&&$("main").contains(a)&&/^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName))||[...document.querySelectorAll("#main input[type=password]")].some(i=>i.value);};
let RENDERING=0;
async function render(){
  const my=++RENDERING;
  const cur=PARENT[S.tab]||S.tab;
  document.querySelectorAll("#nav .nl[data-tab]").forEach(b=>{const on=b.dataset.tab===cur;b.classList.toggle("on",on);if(on)b.setAttribute("aria-current","page");else b.removeAttribute("aria-current");});
  const m=$("main");if(!m.innerHTML)m.innerHTML=skel(6);
  setTitle();
  try{
    let html="";
    if(["overview","hosts","actions","changes","host"].includes(S.tab)){
      const [lab,now,ov,rv]=await Promise.all([api("/api/lab"),api("/api/now"),S.tab==="overview"?api("/api/overview"):Promise.resolve({data:S.ov}),
        ["actions","changes"].includes(S.tab)?api("/api/xdr/review"):Promise.resolve({data:S.rv})]);
      S.lab=lab.data;S.now=now.data;if(ov.data)S.ov=ov.data;S.rv=rv.data;
      if(S.tab==="host"){const [f,a]=await Promise.all([api("/api/xdr/findings?host="+encodeURIComponent(S.arg)),api("/api/activity?n=60&host="+encodeURIComponent(S.arg))]);S.hfind=f.data;S.hact=a.data;}
      html=S.tab==="overview"?overview():S.tab==="hosts"?hostsPage():S.tab==="host"?hostPage(S.arg):S.tab==="changes"?changesPage():actionsPage();
    }
    else if(S.tab==="security"){
      const calls=[api("/api/lab"),api("/api/xdr/findings"),api("/api/cve")];
      if(S.sec==="cves")calls.push(api("/api/cve/list?"+new URLSearchParams(Object.entries(Object.assign({limit:innerWidth<900?25:50},S.cq)).filter(([k,v])=>v!==""&&v!=null))));
      const [lab,fd,cs,cl]=await Promise.all(calls);S.lab=lab.data;S.fd=fd.data;S.cs=cs.data;S.cl=cl?cl.data:null;html=securityPage();}
    else if(S.tab==="cve"){const q=/^\d+$/.test(S.arg)?"id="+S.arg:"cve="+encodeURIComponent(S.arg);const r=await api("/api/cve/item?"+q);html=cvePage(r.data);}
    else if(S.tab==="services"){const r=await api("/api/overview");S.ov=r.data;html=services();}
    else if(S.tab==="fixes"){const r=await api("/api/cardinal/tasks");S.fx=r.data;html=fixesPage();}
    else if(S.tab==="coding"){const r=await api("/api/t3code");html=codingPage(r.data||{});}
    else if(S.tab==="addclient"){const r=await api("/api/xdr/clients");html=addClientPage(r.data);}
    else if(S.tab==="resources"){const r=await api("/api/xdr/resources");html=resourcesPage(r.data);}
    else if(S.tab==="attack"){const [a,fd]=await Promise.all([api("/api/xdr/attack"),api("/api/xdr/findings")]);html=attackPage(a.data,fd.data);}
    else if(S.tab==="activity"){const q=new URLSearchParams(Object.entries(S.af||{}).filter(([k,v])=>v));q.set("n","500");
      const [a,lab]=await Promise.all([api("/api/activity?"+q),api("/api/lab")]);S.lab=lab.data;html=activityPage(a.data);}
    else if(S.tab==="settings"){const [r,rv]=await Promise.all([api("/api/config"),api("/api/xdr/review")]);S.cfg=r.data;S.rv=rv.data;html=settings();}
    else if(S.tab==="backups"){const [r,lab]=await Promise.all([api("/api/backups"),api("/api/lab")]);S.bk=r.data;S.lab=lab.data;S.bkEdit=null;S.bkSet={};html=backups();}
    else if(S.tab==="audit"){const r=await api("/api/audit?n=500");html=audit(r.data);}
    if(my!==RENDERING)return;                       // a newer render (another page) started meanwhile
    const y=window.scrollY,had=m.contains(document.activeElement)&&document.activeElement!==m,key=had?fkey(document.activeElement):null;
    m.innerHTML=html;applyTables();setTitle();nav();window.scrollTo(0,y);
    if(S.moved)$("title").focus({preventScroll:true});                              // a new page: a screen reader starts at its heading
    else if(had&&!(key&&refocus(m,key)))$("title").focus({preventScroll:true});     // what had the focus is gone (decided): never drop to the top
    S.moved=false;
    if(S.focus){const e=$(S.focus);S.focus=null;if(e){e.scrollIntoView({block:"center"});e.classList.add("flash");e.setAttribute("tabindex","-1");e.focus({preventScroll:true});}}
    $("updated").textContent="updated "+new Date().toLocaleTimeString();
  }catch(e){if(e.message!=="signed out"&&my===RENDERING)m.innerHTML=`<div class="msg err" role="alert">${esc(e.message)}</div>`;}
}
function setTitle(){
  const t=S.tab==="host"?`<span class="crumb">Hosts /</span> ${esc(S.arg)}`:S.tab==="cve"?`<span class="crumb">Security /</span> ${esc(S.cveTitle||S.arg)}`:esc(TITLES[S.tab]||"");
  $("title").innerHTML=t;document.title=(S.tab==="host"?S.arg:S.tab==="cve"?(S.cveTitle||S.arg):TITLES[S.tab]||"")+" · lab console";}
const X=()=>(S.lab&&S.lab.xdr)||{};
const nowOf=h=>((S.now&&S.now.hosts)||{})[h]||{};
const hostNames=()=>[...new Set([...Object.keys(X().hosts||{}),...Object.keys((S.now&&S.now.hosts)||{})])].sort();
function agentPill(hs,now){
  if(!hs||!hs.has_agent)return now&&now.up?pill("online","ok"):pill("report only","mut");
  if(hs.silent)return pill("silent "+age(hs.last_seen_age),"bad");
  return pill("online","ok");
}
function findingPills(f){f=f||{};const p=["HIGH","MED","LOW"].filter(s=>f[s]).map(s=>pill(s+" "+f[s],sevCls(s))).join(" ");return p||pill("clean","ok");}
const laneOf=a=>a.lane==="lab"?"lab":"security",LANE_PAGE={lab:"changes",security:"actions"};   // Lab changes / Needs you
const openIn=lane=>(X().open_actions||[]).filter(a=>laneOf(a)===lane);
function backupPills(b){if(!b)return"";return Object.entries(b.modes||{}).filter(([m,x])=>x.on||x.scheduled).map(([m,x])=>{const l={claude:"Claude",full:"full",desktop:"desktop",sync:"sync"}[m]||m;
  if(!x.scheduled)return pill(l+": waiting for approval","warn");if(x.last_ok===false)return pill(l+" failed","bad");if(x.last_ok)return pill(l+" "+age(x.age),"ok");return pill(l+": scheduled","mut");}).join(" ");}
function hostCard(h){
  const hs=(X().hosts||{})[h]||{},n=nowOf(h);
  const t=[n.temp!=null?pill("max "+deg(n.temp),lvl(n.temp,70,85)):"",n.gpu_temp!=null?pill("GPU "+deg(n.gpu_temp)+(n.gpu_util!=null?" · "+pct(n.gpu_util):""),lvl(n.gpu_temp,78,90)):"",
    n.uptime!=null?pill("up "+age(Math.round(n.uptime)),"mut"):""].join(" ");
  const down=hs.has_agent&&(hs.silent||n.up===false);
  return `<div class="host click ${down?"down":""}" data-act="host" data-h="${esc(h)}">
  <div class="hh"><button class="rowb" data-act="host" data-h="${esc(h)}"><b>${esc(h)}</b><span class="sr">: findings, activity and graphs</span></button>${agentPill(hs,n)}<span class="sp"></span><span class="who">${glink(h)}</span></div>
  <div class="m"><span>CPU</span>${bar(n.cpu,.7,.9)}<span class="v">${pct(n.cpu)}</span></div>
  <div class="m"><span>Memory</span>${bar(n.mem,.8,.95)}<span class="v">${pct(n.mem)}</span></div>
  <div class="m"><span>Disk</span>${bar(n.disk,.8,.9)}<span class="v">${pct(n.disk)}</span></div>
  <div class="temps">${t||"<span class='who'>no temperature sensors reported</span>"}</div>
  <div class="hf">${findingPills(hs.findings)} ${backupPills(hs.backup)}${n.failed_units?" "+pill(n.failed_units+" failed units","bad"):""}</div></div>`;
}
function overview(){
  const lab=S.lab||{},hd=lab.headline||{},now=(S.now&&S.now.hosts)||{},o=S.ov||{},sm=o.summary||{},p=o.prometheus||{};
  const hosts=hostNames(),online=hosts.filter(h=>now[h]&&now[h].up).length;
  let hot=null,hotH="";hosts.forEach(h=>{const x=now[h]||{},t=Math.max(x.temp||0,x.gpu_temp||0);if(t>0&&(hot==null||t>hot)){hot=t;hotH=h;}});
  const fire=(p.alerts||[]).filter(a=>a.state==="firing");
  const bkFail=Object.values(X().hosts||{}).reduce((n,hs)=>n+Object.values((hs.backup||{}).modes||{}).filter(x=>x.last_ok===false).length,0);
  const high=(hd.findings||{}).HIGH||0,labw=hd.awaiting_lab||0,wait=(hd.awaiting_approval||0)-labw;
  let h=`<div class="kpis">${kpi("Hosts online",online+" / "+hosts.length,online===hosts.length?"ok":"warn","all hosts",'data-act="tab" data-tab="hosts"')}
  ${kpi("Hottest",hot==null?"–":deg(hot),hot==null?"":lvl(hot,75,88),hot==null?"no sensors":hotH+": CPU or GPU",hot==null?"":`data-act="host" data-h="${esc(hotH)}"`)}
  ${kpi("Needs you",wait,wait?"warn":"ok","security fixes to decide",'data-act="tab" data-tab="actions"')}
  ${kpi("Lab changes",labw,labw?"warn":"ok","your changes to approve",'data-act="tab" data-tab="changes"')}
  ${kpi("HIGH findings",high,high?"bad":"ok","see them in Security",'data-act="findings" data-sev="HIGH"')}
  ${kpi("Alerts firing",fire.length,fire.length?"bad":"ok","jump to the list",'data-act="scroll" data-to="alerts"')}
  ${kpi("Services healthy",(sm.ok==null?"–":sm.ok+" / "+on(sm)),sm.ok===on(sm)?"ok":"warn","open Services",'data-act="tab" data-tab="services"')}
  ${kpi("Backups failing",bkFail,bkFail?"bad":"ok","open Backups",'data-act="tab" data-tab="backups"')}</div>`;
  if(lab.available===false||(lab.xdr&&lab.xdr.available===false))h+=`<div class="msg err">Lab data: ${esc(lab.error||(lab.xdr||{}).error||"unavailable")}</div>`;
  if(S.now&&!S.now.ok)h+=`<div class="msg err">Current values (Prometheus): ${esc(S.now.error)}</div>`;
  h+=`<div class="card"><h2>${ico("hosts")} Hosts <span class="who">click a host for its findings, activity and graphs</span></h2>${hosts.length?`<div class="hosts">${hosts.map(hostCard).join("")}</div>`:`<div class="empty">No hosts yet. <button class="lnk" data-act="tab" data-tab="addclient">Add your first client</button></div>`}</div>`;
  const all=openIn("security"),acts=all.slice(0,6),mine=openIn("lab");
  if(mine.length)h+=`<div class="card"><h2>${ico("changes")} Lab changes <span class="who">${mine.length} you made in the console; each runs once you approve it</span></h2>${actTable(mine.slice(0,6),false,"ov_lab")}${mine.length>6?`<p><button class="lnk" data-act="tab" data-tab="changes">all ${mine.length} →</button></p>`:""}</div>`;
  h+=`<div class="cols"><div class="card"><h2>${ico("actions")} Needs you <span class="who">${all.length} open</span></h2>${acts.length?actTable(acts,false,"ov_act")+(all.length>6?`<p><button class="lnk" data-act="tab" data-tab="actions">all ${all.length} →</button></p>`:""):`<div class="empty">Nothing waits for you.</div>`}</div>
  <div class="card" id="alerts"><h2>${ico("alert")} Alerts firing <span class="who">from Prometheus</span></h2>${!p.available?`<div class="msg err">Prometheus: ${esc(p.error||"unavailable")}</div>`:fire.length?`<div class="wrap"><table><thead><tr><th>Alert</th><th>Where</th><th>Since</th></tr></thead><tbody>${fire.map(a=>`<tr${a.host&&hosts.includes(a.host)?` class="click" data-act="host" data-h="${esc(a.host)}" tabindex="0"`:""}><td>${pill(a.name,a.severity==="critical"?"bad":"warn")}<div class="who">${esc(a.summary)}</div></td><td>${esc(a.host||"–")}</td><td title="${esc(a.since)}">${esc(ago(a.since))}</td></tr>`).join("")}</tbody></table></div>`:`<div class="empty">Nothing firing.</div>`}</div></div>`;
  const svc=(o.services||[]);
  h+=`<div class="card"><h2>${ico("services")} Services <span class="who">click one to control it or read its logs</span></h2><div class="row">${svc.map(s=>`<button class="pill ${vcls(s.verdict)||"mut"}" data-act="svc" data-svc="${esc(s.service)}" title="${esc(s.verdict)}">${esc(s.service)}</button>`).join(" ")||"<span class='who'>Docker not reachable</span>"}</div></div>`;
  return h;
}
function hostsPage(){
  const hosts=hostNames();
  return `<div class="card"><h2>${ico("hosts")} Hosts <span class="who">latest agent reports; history is in Grafana. Click a row for the host's page.</span></h2><div id="hmsg"></div>
  <div class="tools">${search("t_hosts","Search hosts…")}<span class="sp"></span><button class="b pri" data-act="tab" data-tab="addclient">${ico("plus")} Add client</button></div>
  <div class="wrap"><table id="t_hosts"><thead><tr>${th("t_hosts","Host",0)}${th("t_hosts","Status",1)}${th("t_hosts","CPU",2,1)}${th("t_hosts","Memory",3,1)}${th("t_hosts","Disk",4,1)}${th("t_hosts","Hottest",5,1)}${th("t_hosts","GPU",6,1)}${th("t_hosts","Uptime",7,1)}<th>Findings</th><th>Backups</th><th></th></tr></thead><tbody>
  ${hosts.map(h=>{const hs=(X().hosts||{})[h]||{},n=nowOf(h);return `<tr data-r class="click" data-act="host" data-h="${esc(h)}" tabindex="0"><td><b>${esc(h)}</b><div class="who">${esc((hs.os||"").slice(0,40))}</div></td><td>${agentPill(hs,n)}</td>
  <td class="n" data-l="CPU" data-v="${n.cpu??""}">${pct(n.cpu)}</td><td class="n" data-l="Memory" data-v="${n.mem??""}">${pct(n.mem)}</td><td class="n" data-l="Disk" data-v="${n.disk??""}">${pct(n.disk)}</td><td class="n" data-l="Hottest" data-v="${n.temp??""}">${deg(n.temp)}</td><td class="n" data-l="GPU" data-v="${n.gpu_temp??""}">${deg(n.gpu_temp)}${n.gpu_util!=null?" · "+pct(n.gpu_util):""}</td>
  <td class="n" data-l="Uptime" data-v="${n.uptime??""}">${n.uptime!=null?age(Math.round(n.uptime)):"–"}</td><td>${findingPills(hs.findings)}</td><td>${backupPills(hs.backup)||"<span class='who'>–</span>"}</td>
  <td><div class="hacts">${glink(h)}${hs.has_agent?`<button class="b sm nw" data-act="hostaudit" data-h="${esc(h)}" ${admin()?"":"disabled"}>Audit now</button>`:""}</div></td></tr>`;}).join("")||emptyRow(11,"No hosts yet: use Add client")}
  </tbody></table><div class="empty hide" data-none="t_hosts">No host matches.</div></div></div>
  <div class="card"><h2>${ico("activity")} XDR controller</h2><p class="who">Queue work for labxdr, as <span class="mono">lab-xdr cycle</span> would: it re-reads every report and proposes fixes. Proposed fixes wait for you in <button class="lnk" data-act="tab" data-tab="actions">Needs you</button>.</p>
  <div class="row"><button class="b pri" data-act="cycle" ${admin()?"":"disabled"}>Run an analysis cycle now</button></div><div id="xmsg"></div></div>`;
}
const CLSTATE={plain:["refused: not on HTTPS, run the update line","bad"],current:["up to date","ok"],updating:["updating","acc"],manual:["update by hand","warn"],failed:["update failed","bad"],old:["run the update line","warn"],never:["not installed yet","mut"],windows:["run the Windows update line","warn"]};
// navigator.clipboard exists only on https or localhost; the console is usually plain http on the LAN
async function copyText(t){try{await navigator.clipboard.writeText(t);return true;}catch(e){}
  const x=document.createElement("textarea");x.value=t;x.setAttribute("readonly","");document.body.appendChild(x);x.select();let ok=false;try{ok=document.execCommand("copy");}catch(e){}x.remove();return ok;}
const WINHOW=`<p>Right-click Start, choose <b>Terminal (Admin)</b> or <b>Windows PowerShell (Admin)</b>, and paste:</p>`;
const cmdBox=c=>`<pre class="logs">${esc(c)}</pre><div class="row"><button class="b pri" data-act="copy" data-t="${esc(c)}">copy</button></div>`;
// both lines carry the one token: choosing the system only changes which is shown
const clLine=n=>n&&n.expires>Date.now()/1000?`<h3>Run this on ${esc(n.host)}${S.clos==="windows"?": PowerShell as administrator":""}</h3>${S.clos==="windows"?WINHOW:""}${cmdBox(S.clos==="windows"?n.windows_command:n.command)}<p class="who">Works once, until ${when(n.expires)}. ${n.known?`${esc(n.host)} is enrolled already: it keeps its key, its backups and its history.`:"The host appears below as soon as its agent polls, usually within a minute."}</p>`:"";
function addClientPage(d){
  d=d||{};const hs=d.hosts||[],n=S.newcl;
  if(d.available===false)return `<div class="msg err">labxdr: ${esc(d.error||"unavailable")}</div>`;
  return `<div class="card"><h2>${ico("plus")} Add a client <span class="who">Linux with systemd (Debian, Ubuntu, Proxmox, Kali, Arch, Manjaro, CachyOS, Fedora, openSUSE) or Windows 10/11</span></h2>
  <p>Name the host, choose its system, create its command, and paste that one line into a terminal on it. It installs what the agent needs and starts it. No repo checkout, no config file to copy.</p>
  <form id="clf" class="row" autocomplete="off"><input id="cl_host" aria-label="Host name" placeholder="host name, e.g. laptop3" maxlength="63" spellcheck="false" ${admin()?"":"disabled"}>
  <select id="cl_os" aria-label="The host's system" ${admin()?"":"disabled"}>${[["linux","Linux"],["windows","Windows"]].map(([v,t])=>`<option value="${v}" ${S.clos===v?"selected":""}>${t}</option>`).join("")}</select>
  <input id="cl_pw" type="password" autocomplete="off" aria-label="Your password" placeholder="your password" ${admin()?"":"disabled"}>
  <button class="b pri" type="submit" ${admin()?"":"disabled"}>Create command</button></form><div id="clmsg"></div>
  <div id="cl_line">${clLine(n)}</div></div>
  <div class="card"><h2>${ico("hosts")} Update or repair a client</h2>
  <p>Linux clients update themselves: when labxdr is rebuilt with new client code, each agent fetches it on its next poll, tests it, switches over, and goes back if it does not work. Run a line on a host whose agent is older than that, on a Windows PC after each update of the lab, or to repair a client. It is the same for every enrolled host and holds no key.</p>
  ${d.update_command?`<h3>Linux</h3>${cmdBox(d.update_command)}${d.windows_update_command?`<h3>Windows: PowerShell as administrator</h3>${cmdBox(d.windows_update_command)}`:""}`:`<div class="msg err">${esc(d.error||"no installer available")}</div>`}
  <div class="wrap"><table><thead><tr><th>Host</th><th>Client</th><th>Connection</th><th>Version</th><th>Last poll</th></tr></thead><tbody>${hs.map(h=>{const c=CLSTATE[h.state]||[h.state,"mut"];
    return `<tr><td><button class="lnk" data-act="host" data-h="${esc(h.host)}">${esc(h.host)}</button><div class="who">${esc((h.os||"").slice(0,48))}</div></td><td>${pill(c[0],c[1])}${h.error?`<div class="who">${esc(h.error)}</div>`:""}${h.auto===false&&h.state==="current"&&!(h.os||"").startsWith("Windows")?`<div class="who">automatic updates are off on this host</div>`:""}</td><td>${h.tls?pill("HTTPS","ok"):h.state==="never"?"–":pill("not encrypted","warn")}</td><td class="mono">${esc(h.version||"–")}</td><td>${h.last_seen?esc(ago(h.last_seen)):"never"}</td></tr>`;}).join("")||emptyRow(5,"No host is enrolled yet.")}</tbody></table></div>
  <p class="who">labxdr serves client ${esc((d.version||"–").slice(0,12))}. A host opts out of automatic updates with <span class="mono">--no-auto-update</span>.</p></div>
  ${d.trust_command?`<div class="card"><h2>${ico("security")} Trust this lab's certificate</h2>
  <p>Hosts with the agent do this by themselves, Windows included. On another Linux device, this line makes the system and its browsers accept the lab's HTTPS pages without a warning. It holds no secret.</p>
  ${cmdBox(d.trust_command)}
  <p class="who">Phone, Windows or macOS: open <span class="mono">http://${esc(location.hostname)}/lab-ca.crt</span>, compare the SHA-256 fingerprint, then install it as a certificate authority. Fingerprint: <span class="mono">${esc(d.ca_fingerprint||"")}</span></p></div>`:""}`;
}
document.addEventListener("change",ev=>{if(ev.target.id!=="cl_os")return;S.clos=ev.target.value;$("cl_line").innerHTML=clLine(S.newcl);if(S.newcl)$("say").textContent="Now showing the line for "+(S.clos==="windows"?"Windows":"Linux");});
document.addEventListener("submit",async ev=>{if(ev.target.id!=="clf")return;ev.preventDefault();
  const host=$("cl_host").value.trim().toLowerCase(),pw=$("cl_pw").value;
  if(!/^[a-z0-9][a-z0-9_.-]{0,62}$/.test(host)){msg("clmsg","a host name is lowercase letters, digits, '.', '_' and '-'","err");$("cl_host").focus();return;}
  if(!pw){msg("clmsg","enter your password: the command lets a machine into the lab","err");$("cl_pw").focus();return;}
  const r=await api("/api/xdr/enroll",{body:{host,password:pw}});$("cl_pw").value="";
  if(!r.ok){msg("clmsg",esc(r.data.error||"failed"),"err");return;}
  S.newcl=r.data;document.activeElement.blur();render();});
const fsize=b=>{if(b==null)return"–";const u=["B","KB","MB","GB","TB"];let i=0;b=+b;while(b>=1024&&i<4){b/=1024;i++;}return (i<2?Math.round(b):b.toFixed(1))+" "+u[i];};
const RISK={safe:["safe","ok","loses nothing you need: caches and rebuildable data"],review:["review","warn","probably unused: look first"],careful:["careful","bad","holds data: only you know"]};
const riskPill=r=>{const x=RISK[r]||[r,"mut",""];return `<span class="pill ${x[1]}" title="${esc(x[2])}">${esc(x[0])}</span>`;};
function resourcesPage(d){
  if(!d||d.available===false)return `<div class="card empty">labxdr's resources view is not available${d&&d.error?": "+esc(d.error):""}.</div>`;
  if(!d.enabled)return `<div class="card empty">Resource checks are off (Settings → labxdr → Resources).</div>`;
  const hosts=d.hosts||[],t=d.totals||{},recs=hosts.flatMap(h=>(h.recommendations||[]).map(r=>Object.assign({host:h.host},r)));
  const urgent=recs.filter(r=>r.severity==="HIGH"||r.severity==="MED").length;
  const sf=t.soonest_full,lr=t.least_ram;
  let x=`<div class="kpis">${kpi("Can be freed",fsize(t.reclaimable),t.reclaimable>20*2**30?"warn":"","safe + review, all hosts")}
  ${kpi("Recommendations",String(recs.length),urgent?"warn":"ok",urgent?urgent+" need you soon":"nothing urgent")}
  ${kpi("Next disk full",sf?sf[0]+" d":"none",sf?(sf[0]<3?"bad":sf[0]<14?"warn":""):"ok",sf?sf[1]+" "+sf[2]:"no disk filling steadily")}
  ${kpi("Least RAM free",lr?pct(lr[0]):"–",lr?lvl(1-lr[0],.8,.95):"",lr?lr[1]:"")}</div>`;
  const rows=recs.map(r=>`<tr data-r><td class="nw"><b>${esc(r.host)}</b></td><td data-v="${{HIGH:3,MED:2,LOW:1,INFO:0}[r.severity]||0}">${sevPill(r.severity)}</td>
    <td><b>${esc(r.title)}</b><div class="who">${esc(r.detail)}</div></td><td class="n nw" data-v="${r.bytes||0}">${r.bytes?fsize(r.bytes):"–"}</td><td>${riskPill(r.risk)}</td>
    <td class="fix"><code class="mono">${esc(r.how)}</code> <button class="b sm" data-act="copy" data-t="${esc(r.how)}" title="copy the command">copy</button></td></tr>`).join("");
  x+=`<div class="card"><h2>${ico("db")} Recommendations <span class="who">what is taking disk and memory, and how to reclaim it. Nothing is deleted for you: run the command on the host yourself.
    Hosts measure every ${esc(Math.round((d.scan_minutes||360)/60))} h; MED and HIGH also wait in <button class="lnk" data-act="tab" data-tab="actions">Needs you</button>.</span></h2>
  <div class="tools">${search("t_res","Search recommendations…")}</div><div id="resmsg"></div>
  <div class="wrap tall"><table id="t_res"><thead><tr>${th("t_res","Host",0)}${th("t_res","Severity",1,1)}<th>What</th>${th("t_res","Frees",3,1)}<th>Risk</th><th>How</th></tr></thead>
  <tbody>${rows||emptyRow(6,"Nothing to recommend: no bloat found.")}</tbody></table><div class="empty hide" data-none="t_res">No recommendation matches.</div></div></div>`;
  for(const h of hosts){
    const used=h.mem_total?1-(h.mem_avail||0)/h.mem_total:null,sw=h.swap_total?1-(h.swap_free||0)/h.swap_total:null;
    const disks=(h.disks||[]).map(k=>{const u=k.size?1-(k.free||0)/k.size:null;return `<div class="m"><span class="mono" title="${esc(k.mount)}">${esc(k.mount)}</span>${bar(u,.85,.95)}<span class="v">${pct(u)}</span></div>
      <div class="who sub">${fsize(k.free)} free of ${fsize(k.size)}${k.days_to_full!=null?` · <b class="${k.days_to_full<3?"bad":k.days_to_full<14?"warn":""}">full in ~${esc(k.days_to_full)} d</b>`:""}</div>`;}).join("");
    const top=(h.top_mem||[]).map(s=>`<tr><td>${esc(s.name)} <span class="who">${esc(s.kind||"")}</span></td><td class="n">${fsize(s.mem)}</td><td class="n">${s.cpu==null?"–":(s.cpu*100).toFixed(0)+"%"}</td></tr>`).join("");
    const places=(h.places||[]).map(p=>`<tr data-r><td class="nw">${esc(p.area)}</td><td>${esc(p.place)}${p.truncated?" <span class='who'>(at least)</span>":""}</td><td class="n" data-v="${p.bytes}">${fsize(p.bytes)}</td><td class="n" data-v="${p.reclaimable||0}">${p.reclaimable==null?"–":fsize(p.reclaimable)}</td></tr>`).join("");
    const tid="t_pl_"+h.host.replace(/[^a-z0-9]/gi,"_");
    x+=`<div class="card"><h2>${ico("hosts")} <button class="lnk" data-act="host" data-h="${esc(h.host)}">${esc(h.host)}</button>
      <span class="who">${h.scan_at?"measured "+esc(ago(h.scan_at))+(h.scan_ms!=null?" in "+(h.scan_ms/1000).toFixed(1)+" s":"")+(h.scan_truncated?" (stopped early: sizes are at least)":""):"no disk scan yet: the agent sends one on its next poll"}</span><span class="sp"></span>${glink(h.host)}</h2>
      <div class="grid"><div><h3>Disks</h3>${disks||"<span class='who'>no disks reported</span>"}</div>
      <div><h3>Memory</h3><div class="m"><span>RAM</span>${bar(used,.8,.95)}<span class="v">${pct(used)}</span></div><div class="who sub">${fsize(h.mem_avail)} available of ${fsize(h.mem_total)}</div>
      ${h.swap_total?`<div class="m"><span>Swap</span>${bar(sw,.5,.8)}<span class="v">${pct(sw)}</span></div><div class="who sub">${fsize(h.swap_total-(h.swap_free||0))} of ${fsize(h.swap_total)} in use</div>`:""}
      ${top?`<h3>Top memory holders</h3><div class="wrap"><table><thead><tr><th>Service</th><th class="n">Memory</th><th class="n">CPU</th></tr></thead><tbody>${top}</tbody></table></div>`:""}</div></div>
      ${places?`<h3>Places measured</h3><div class="wrap"><table id="${tid}"><thead><tr>${th(tid,"Area",0)}<th>Where</th>${th(tid,"Size",2,1)}${th(tid,"Can go",3,1)}</tr></thead><tbody>${places}</tbody></table></div>`:""}</div>`;
  }
  if(!hosts.length)x+=`<div class="card empty">No host has reported yet.</div>`;
  return x;
}
const STAGES={access:"getting in",execution:"running code",credential:"credentials",discovery:"looking around",persistence:"staying",impact:"using it",other:"other"};
const tlink=t=>{const m=(t||"").match(/^T(\d{4})(?:\.(\d{3}))?$/);return m?`<a href="https://attack.mitre.org/techniques/T${m[1]}/${m[2]?m[2]+"/":""}" target="_blank" rel="noopener" title="MITRE ATT&amp;CK ${esc(t)}">${esc(t)}</a>`:esc(t);};
function attackPage(d,fd){
  if(!d||d.available===false)return `<div class="card empty">labxdr's ATT&amp;CK view is not available${d&&d.error?": "+esc(d.error):""}.</div>`;
  const rows=d.techniques||[],hosts=[...new Set(rows.map(r=>r.host))];
  const chains=fd&&fd.available!==false?Object.entries(fd).filter(([h,v])=>Array.isArray(v)).flatMap(([h,fs])=>fs.filter(f=>f.area==="attack").map(f=>Object.assign({host:h},f))):[];
  const day=rows.filter(r=>Date.now()/1000-r.last<86400).length,both=rows.filter(r=>(r.sources||[]).length>1).length;
  let x=`<div class="kpis">${kpi("Attack chains",String(chains.length),chains.length?"bad":"ok",chains.length?"treat the host as compromised":"no full sequence in "+esc(d.window_minutes)+" min")}
  ${kpi("Techniques seen",String(rows.length),rows.length?"warn":"ok","last "+esc(d.days)+" days")}
  ${kpi("Last 24 h",String(day),day?"warn":"ok","techniques")}
  ${kpi("Seen by two sources",String(both),"","XDR and Wazuh agree")}</div>`;
  if(chains.length)x+=`<div class="card"><h2>${ico("security")} Attack chains <span class="who">getting in or running code, then staying, then using it: on one host, in order, within ${esc(d.window_minutes)} min</span></h2>`
    +chains.map(c=>`<div class="m"><b><button class="lnk" data-act="host" data-h="${esc(c.host)}">${esc(c.host)}</button></b> ${sevPill(c.severity)} ${cveLinks(c.text)}<div class="who">${esc(c.fix||"")} · seen by ${esc((c.sources||[]).join(", "))}</div></div>`).join("")+`</div>`;
  const tr=rows.map(r=>`<tr data-r><td class="nw"><button class="lnk" data-act="host" data-h="${esc(r.host)}">${esc(r.host)}</button></td><td class="nw mono">${tlink(r.technique)}</td>
    <td class="nw">${esc(STAGES[r.stage]||r.stage)}</td><td class="n" data-v="${r.count}">${esc(r.count)}</td><td class="nw" data-v="${r.first}">${esc(ago(r.first))}</td>
    <td class="nw" data-v="${r.last}">${esc(ago(r.last))}</td><td>${(r.sources||[]).map(s=>pill(s,s==="wazuh"?"acc":"mut")).join(" ")}</td><td class="who">${esc((r.refs||[]).join(", "))}</td></tr>`).join("");
  const vh=Object.entries((d.vulns||{}).hosts||{});
  if(vh.length)x+=`<div class="card"><h2>${ico("security")} Vulnerabilities: Wazuh and the XDR <span class="who">the same hosts' CVE lists side by side, ${(d.vulns||{}).at?"compared "+esc(ago(d.vulns.at)):""}. After two weeks of these, pick one source of truth (docs/WAZUH.md, Phase 4).</span></h2>
    <div class="wrap"><table><thead><tr><th>Host</th><th class="n">Both</th><th class="n">Only Wazuh</th><th class="n">Only XDR</th><th class="n">Agreement</th><th>Examples only Wazuh / only XDR</th></tr></thead><tbody>`
    +vh.map(([h,c])=>`<tr><td class="nw">${esc(h)} <span class="who">${esc(c.agent||"")}</span></td><td class="n">${esc(c.both)}</td><td class="n">${esc(c.wazuh_only)}</td><td class="n">${esc(c.xdr_only)}</td>
      <td class="n">${c.agreement==null?"–":pct(c.agreement)}</td><td class="who">${cveLinks(((c.samples||{}).wazuh_only||[]).join(" "))} / ${cveLinks(((c.samples||{}).xdr_only||[]).join(" "))}</td></tr>`).join("")+`</tbody></table></div></div>`;
  x+=`<div class="card"><h2>${ico("security")} Techniques seen <span class="who">MITRE ATT&amp;CK techniques per host from the XDR's own detections and Wazuh's alerts, last ${esc(d.days)} days. A table, not a matrix: each id links to its MITRE page.</span></h2>
  <div class="tools">${search("t_att","Search hosts, techniques…")}<span class="sp"></span><span class="who">${esc(hosts.length)} host(s)</span></div>
  <div class="wrap tall"><table id="t_att"><thead><tr>${th("t_att","Host",0)}${th("t_att","Technique",1)}${th("t_att","Stage",2)}${th("t_att","Times",3,1)}${th("t_att","First",4,1)}${th("t_att","Last",5,1)}<th>Seen by</th><th>From</th></tr></thead>
  <tbody>${tr||emptyRow(8,"No ATT&amp;CK technique seen in the last "+esc(d.days)+" days.")}</tbody></table><div class="empty hide" data-none="t_att">No technique matches.</div></div></div>`;
  return x;
}
function findTable(tid,fs,withHost){
  const rows=fs.map(f=>{const m=(f.text||"").match(CVE_IN);return `<tr data-r ${m?`class="click" data-act="cve" data-cve="${esc(m[1].toUpperCase())}" tabindex="0" title="open ${esc(m[1])}"`:""}>${withHost?`<td class="nw"><b>${esc(f.host)}</b></td>`:""}<td data-v="${{HIGH:3,MED:2,LOW:1}[f.severity]||0}">${sevPill(f.severity)}</td><td class="nw">${esc(f.area)}</td><td>${esc(f.text)}${m?` <span class="pill acc mut">details →</span>`:""}</td><td class="who fix">${cveLinks(f.fix,f.text)}</td></tr>`;}).join("");
  const o=withHost?1:0;
  return `<div class="wrap tall"><table id="${tid}"><thead><tr>${withHost?th(tid,"Host",0):""}${th(tid,"Severity",o,1)}${th(tid,"Area",o+1)}<th>Finding</th><th>Fix</th></tr></thead><tbody>${rows||emptyRow(4+o,"No findings: clean.")}</tbody></table><div class="empty hide" data-none="${tid}">No finding matches.</div></div>`;
}
function wazuhKpi(w){
  if(!w)return kpi("Wazuh agent","none","","the lab agent found no Wazuh agent on this host");
  const st=w.running===false?["stopped","bad"]:w.connected===false?["not connected","warn"]:w.connected?["connected","ok"]:w.running?["running","ok"]:["installed",""];
  const who=(w.id?"#"+w.id+" ":"")+(w.name||"");
  return kpi("Wazuh agent",st[0],st[1],[who,w.manager?"→ "+w.manager:"",w.version?"v"+w.version:""].filter(Boolean).join(" · "));}
function hostPage(h){
  const hs=(X().hosts||{})[h]||{},n=nowOf(h),known=hostNames().includes(h);
  if(!known)return `<div class="card empty">No host called ${esc(h)}. <button class="lnk" data-act="tab" data-tab="hosts">All hosts</button></div>`;
  const fs=(S.hfind&&S.hfind.available!==false&&Array.isArray(S.hfind[h]))?S.hfind[h]:null;
  const acts=(X().open_actions||[]).filter(a=>a.host===h);const rows=((S.hact||{}).rows||[]);
  const cves=(fs||[]).filter(f=>f.area==="cve");
  let x=`<div class="tools"><button class="b" data-act="tab" data-tab="hosts">${ico("back")} All hosts</button><span class="sp"></span><button class="b" data-act="tab" data-tab="resources">${ico("db")} Storage and RAM</button>${glink(h,"b")}
  ${hs.has_agent?`<button class="b" data-act="hostaudit" data-h="${esc(h)}" ${admin()?"":"disabled"}>Audit now</button>`:""}</div><div id="hmsg"></div>
  <div class="kpis">${kpi("Agent",hs.has_agent?(hs.silent?"silent":"online"):(n.up?"online":"report only"),hs.silent?"bad":"ok",hs.last_seen?"last seen "+ago(hs.last_seen):"")}
  ${kpi("CPU",pct(n.cpu),lvl(n.cpu,.7,.9))}${kpi("Memory",pct(n.mem),lvl(n.mem,.8,.95))}${kpi("Disk (fullest)",pct(n.disk),lvl(n.disk,.8,.9))}
  ${kpi("Hottest",deg(n.temp),lvl(n.temp,70,85))}${n.gpu_temp!=null?kpi("GPU",deg(n.gpu_temp),lvl(n.gpu_temp,78,90),n.gpu_util!=null?pct(n.gpu_util)+" busy":""):""}
  ${kpi("Uptime",n.uptime!=null?age(Math.round(n.uptime)):"–","",hs.os||"")}
  ${hs.has_agent?wazuhKpi(hs.wazuh):""}</div>`;
  x+=`<div class="card"><h2>${ico("security")} Findings ${findingPills(hs.findings)} <span class="who">${hs.last_audit?"last audit "+esc(ago(hs.last_audit)):""}</span></h2>
  ${fs?`<div class="tools">${search("t_hf","Search findings…")}</div>${findTable("t_hf",fs,false)}`:`<div class="msg err">${esc((S.hfind||{}).error||"findings unavailable")}</div>`}</div>`;
  x+=`<div class="cols"><div class="card"><h2>${ico("actions")} Waiting for you <span class="who">${acts.length}</span></h2>${acts.length?actTable(acts,false,"h_act"):`<div class="empty">Nothing waits for you on ${esc(h)}.</div>`}</div>
  <div class="card"><h2>${ico("bug")} CVEs on this host <span class="who">${cves.length}</span></h2>${cves.length?`<div class="wrap"><table><tbody>${cves.map(f=>{const m=(f.text||"").match(CVE_IN);return `<tr ${m?`class="click" data-act="cve" data-cve="${esc(m[1].toUpperCase())}" tabindex="0"`:""}><td>${sevPill(f.severity)}</td><td>${esc(f.text)}</td></tr>`;}).join("")}</tbody></table></div>`
    :`<div class="empty">No watched CVE matches this host's software. ${cvePassNote()}</div>`}</div></div>`;
  x+=`<div class="card"><h2>${ico("backups")} Backups</h2><div class="row">${backupPills(hs.backup)||"<span class='who'>No backups switched on for this host.</span>"} <span class="sp"></span><button class="b sm" data-act="tab" data-tab="backups">Manage backups</button></div></div>`;
  x+=`<div class="card"><h2>${ico("activity")} Recent activity <span class="who">the XDR's log for ${esc(h)}</span></h2><div class="wrap tall"><table><thead><tr><th>When</th><th>Kind</th><th>What happened</th></tr></thead><tbody>${rows.map(r=>`<tr><td class="mono nw">${when(r.ts)}</td><td>${pill(r.kind,sevCls(r.severity))}</td><td>${cveLinks(r.msg)}</td></tr>`).join("")||emptyRow(3,"Nothing logged yet.")}</tbody></table></div>
  <p><button class="lnk" data-act="hostlog" data-h="${esc(h)}">The full activity log for ${esc(h)} →</button></p></div>`;
  return x;
}
const cvePassNote=()=>`Hosts are matched against cve-intel's watched CVEs by labxdr's CVE pass (Settings → labxdr → <i>CVE pass</i>).`;
const WHAT=a=>{if(a.verify==="still_present")return pill("ran, but still there: look by hand","bad");
  switch(a.state){case "awaiting":case "new":return `<span class="pill warn">review and decide</span>${a.severity==="HIGH"?` <span class="who">or ✅ in Discord</span>`:""}`;
  case "expired":return "unanswered: asked again";case "manual":return `<span class="who">no safe automatic fix: do it by hand</span>`;
  case "approved":case "dispatched":return "approved: waiting for the agent";default:return esc(a.state);}};
function actTable(acts,full,tid){return `<div class="wrap"><table id="${tid||""}"><thead><tr><th>Host</th><th>Finding</th>${full?"<th>Change</th>":""}<th>Next step</th></tr></thead><tbody>
  ${acts.map(a=>`<tr class="click" data-act="act" data-id="${esc(a.id)}" data-lane="${laneOf(a)}" tabindex="0"><td class="nw"><b>${esc(a.host)}</b></td><td>${sevPill(a.severity)} ${esc(a.finding)}</td>${full?`<td class="mono nw">${esc(a.verb)} · tier ${esc(a.tier)}</td>`:""}<td>${WHAT(a)}</td></tr>`).join("")}</tbody></table></div>`;}
const OPEN=["awaiting","new","expired","manual"];
function decisionCard(a,canDecide){
  const args=Object.entries(a.args||{}).filter(([k])=>k!=="home").map(([k,v])=>`<dt>${esc(k)}</dt><dd class="mono">${esc(typeof v==="object"?JSON.stringify(v):v)}</dd>`).join("");
  const tri=a.triage?`<div class="msg"><b>AI note${a.triage.by?" from "+esc(a.triage.by):""} (advisory, cannot change the action):</b> priority ${esc(a.triage.priority)}/5, risk ${esc(a.triage.risk)}, suggests ${esc(a.triage.recommend)}. ${esc(a.triage.note||"")}</div>`:"";
  const open=OPEN.includes(a.state),dis=(admin()&&canDecide)?"":"disabled",lab=laneOf(a)==="lab",what=lab?labWhat(a):a.verb+(a.kind==="rollback"?" (rollback)":"");
  const lbl=`aria-label="Your password, for ${esc(a.host)}: ${esc(what)}"`,by=`aria-describedby="ah_${esc(a.id)}"`;
  let ctl="";
  if(open&&a.executable)ctl=`<div class="row"><input type="password" id="pw_${esc(a.id)}" placeholder="your password" autocomplete="current-password" ${lbl} ${dis}>
    <button class="b pri" ${by} data-act="decide" data-d="approve" data-id="${esc(a.id)}" ${dis}>Approve and run</button>
    <button class="b dan" ${by} data-act="decide" data-d="reject" data-id="${esc(a.id)}" ${dis}>Reject</button></div>`;
  else if(open)ctl=`<p class="who">No agent can do this safely (${esc(a.why_not||"manual")}): fix it by hand, then it closes on the next audit. Or dismiss it:</p><div class="row">
    <input type="password" id="pw_${esc(a.id)}" placeholder="your password" autocomplete="current-password" ${lbl} ${dis}><button class="b" ${by} data-act="decide" data-d="reject" data-id="${esc(a.id)}" ${dis}>Dismiss</button></div>`;
  else if(a.rollbackable)ctl=`<div class="row"><input type="password" id="pw_${esc(a.id)}" placeholder="your password" autocomplete="current-password" ${lbl} ${dis}>
    <button class="b" ${by} data-act="decide" data-d="rollback" data-id="${esc(a.id)}" ${dis}>${lab?"Undo":"Roll back"}</button><span class="who">(asks for approval like any change)</span></div>`;
  const res=a.result?`<div class="who desc">result: ${esc(a.result.status||"")} ${esc(a.result.detail||"")}</div>`:"";
  const ap=a.approval?`<div class="who">${a.state==="rejected"?"rejected":"approved"} by ${esc(a.approval.platform)}:${esc(a.approval.by)} ${esc(ago(a.approval.at))}</div>`:"";
  const m=(a.finding||"").match(CVE_IN);
  if(lab&&["rejected","failed","refused","rolled_back"].includes(a.state))ctl+=`<p class="who">To be asked again: take the change back on <button class="lnk" data-act="tab" data-tab="backups">Backups</button> and save, then set and save it again.</p>`;
  return `<section class="card" id="act_${esc(a.id)}" aria-labelledby="ah_${esc(a.id)}"><h3 class="ch" id="ah_${esc(a.id)}">${lab?"":sevPill(a.severity)} <button class="lnk" data-act="host" data-h="${esc(a.host)}">${esc(a.host)}</button> <span class="${lab?"":"mono"}">${esc(what)}</span>
    <span class="sp"></span>${pill(STATE_L[a.state]||a.state,a.state==="executed"?"ok":a.state==="failed"||a.verify==="still_present"?"bad":open?"warn":"mut")} <span class="who">tier ${esc(a.tier)}</span></h3>
  <p>${lab?"":"<b>Finding:</b> "} ${esc(a.finding)}${m?` <button class="lnk" data-act="cve" data-cve="${esc(m[1].toUpperCase())}">${esc(m[1])} details →</button>`:""}${a.fix?`<br><span class="who">Fix: ${cveLinks(a.fix,a.finding)}</span>`:""}</p>
  ${args?(lab?`<details><summary>Exactly what the agent is told</summary><dl class="kv">${args}</dl></details>`:`<dl class="kv">${args}</dl>`):""}${a.rationale&&!lab?`<p class="who"><b>Why:</b> ${esc(a.rationale)}</p>`:""}${a.rollback?`<p class="who"><b>Undo:</b> ${esc(a.rollback)}</p>`:""}
  ${tri}${ap}${res}${a.verify==="still_present"?`<div class="msg err">It ran, but the next audit still shows the finding: look at it by hand.</div>`:""}${ctl}<div id="dm_${esc(a.id)}"></div></section>`;}
const STATE_L={awaiting:"waiting for you",new:"waiting for you",expired:"waiting for you",manual:"by hand",approved:"approved",dispatched:"sent to the host",executed:"done",obsolete:"no longer needed",rolled_back:"undone"};
// a lab change in plain words, from its fixed arguments
const BK_L={claude:"Claude Code backup",full:"full home backup",desktop:"desktop look",sync:"home sync"};
function labWhat(a){
  const x=a.args||{},l=BK_L[x.mode]||x.mode||a.verb,when_={hourly:"every hour",daily:"every night",weekly:"every week"}[x.schedule]||x.schedule||"";
  const t=!x.enabled?`stop the ${l}`:x.role==="publish"?`share its desktop look with the other hosts, ${when_}`:x.role==="sync"?`copy the source host's desktop look, ${when_}`:`run the ${l} ${when_}`;
  return a.kind==="rollback"?"undo: "+t:t;}
const howDecided=rv=>`${Number(rv.password_from_tier||0)>0?`your password is asked for changes of tier ${esc(rv.password_from_tier)} or more`:"your password is asked for every decision"}`;
const consoleOff=rv=>rv.console_decisions?"":"<br><b>Console decisions are switched off in labxdr's config (approval.console)</b>: decide in chat or with lab-xdr approve.";
const lane=l=>((S.rv||{}).actions||[]).filter(a=>laneOf(a)===l),isOpen=a=>OPEN.includes(a.state)||a.verify==="still_present";
function decidedTable(done,rv,tid,lab){return done.length?`<div class="card"><h2>${ico("audit")} Decided in the last 7 days <span class="who">${done.length} · open one for its detail${lab?" or to undo it":""}</span></h2><div class="tools">${search(tid,"Search decisions…")}</div>
  <div class="wrap tall"><table id="${tid}"><thead><tr>${th(tid,"Host",0)}${lab?"":th(tid,"Severity",1)}<th>${lab?"Change":"Finding"}</th>${th(tid,"State",lab?2:3)}<th>Decided</th></tr></thead><tbody>
  ${done.map(a=>`<tr data-r class="click" data-act="expand" data-id="${esc(a.id)}" tabindex="0"><td class="nw"><b>${esc(a.host)}</b></td>${lab?"":`<td>${sevPill(a.severity)}</td>`}<td>${lab?esc(labWhat(a)):`${esc(a.finding)} <span class="who mono">${esc(a.verb)}</span>`}</td><td>${pill(STATE_L[a.state]||a.state,a.state==="executed"?"ok":a.state==="failed"?"bad":"mut")}</td><td class="who nw">${a.approval?esc(ago(a.approval.at)):"–"}</td></tr>
  <tr data-sub class="${S.open[a.id]?"":"hide"}"><td colspan="5">${S.open[a.id]?decisionCard(a,rv.console_decisions):""}</td></tr>`).join("")}</tbody></table><div class="empty hide" data-none="${tid}">No decision matches.</div></div></div>`:"";}
// ---- Lab changes: what a person switched in the console and labxdr turned into a request. Security fixes are on Needs you.
function changesPage(){
  const rv=S.rv||{};if(rv.available===false)return `<div class="msg err">XDR detail: ${esc(rv.error)}</div>`;
  const acts=lane("lab"),run=acts.filter(a=>["approved","dispatched"].includes(a.state)),open=acts.filter(isOpen),done=acts.filter(a=>!open.includes(a)&&!run.includes(a)),bad=acts.filter(a=>["failed","refused"].includes(a.state)).length;
  return `<div class="kpis">${kpi("Waiting for you",open.length,open.length?"warn":"ok")}${kpi("Being applied",run.length,"")}${kpi("Failed this week",bad,bad?"bad":"ok")}</div>
  <div class="msg">Changes you made in this console that a host still has to carry out: today that is <button class="lnk" data-act="tab" data-tab="backups">Backups</button>. Nothing happens on a host until you approve it here; ${howDecided(rv)}. Security fixes are on <button class="lnk" data-act="tab" data-tab="actions">Needs you</button>.${consoleOff(rv)}</div>
  ${open.length?`<h2 class="grp">Approve or reject (${open.length})</h2>${open.map(a=>decisionCard(a,rv.console_decisions)).join("")}`:`<div class="card empty">Nothing waits for your approval. Change something on <button class="lnk" data-act="tab" data-tab="backups">Backups</button> and it appears here.</div>`}
  ${run.length?`<h2 class="grp">Approved, being applied (${run.length})</h2>${run.map(a=>decisionCard(a,rv.console_decisions)).join("")}`:""}
  ${decidedTable(done,rv,"t_ldone",true)}`;}
function actionsPage(){
  const rv=S.rv||{},acts=lane("security"),open=acts.filter(isOpen),other=lane("lab").filter(isOpen).length,done=acts.filter(a=>!open.includes(a));
  if(rv.available===false)return `<div class="msg err">XDR detail: ${esc(rv.error)}</div>`;
  const rank={HIGH:0,MED:1,LOW:2},bySev=(x,y)=>(rank[x.severity]??3)-(rank[y.severity]??3);
  const ready=open.filter(a=>a.executable).sort(bySev),hand=open.filter(a=>!a.executable).sort(bySev),ex=ready.length;
  return `<div class="kpis">${kpi("Open",open.length,open.length?"warn":"ok")}${kpi("Can run automatically",ex,"")}${kpi("Fix by hand",open.length-ex,"")}${kpi("HIGH",open.filter(a=>a.severity==="HIGH").length,open.some(a=>a.severity==="HIGH")?"bad":"ok")}</div>
  <div class="msg">Security fixes: what the audits, CVEs and detections found. Review each change, then approve or reject it here: ${howDecided(rv)}.${other?` <b>${other} change${other>1?"s":""} of your own</b> wait${other>1?"":"s"} on <button class="lnk" data-act="tab" data-tab="changes">Lab changes</button>.`:""} The AI fixer's suggestions for what cannot be fixed automatically are in <button class="lnk" data-act="tab" data-tab="fixes">Fixes (AI)</button>. The host's agent runs only the exact change you approved, and only a fixed playbook. Urgent (HIGH) requests can also be approved with ✅ in Discord.
  ${consoleOff(rv)}</div>
  ${open.length?"":`<div class="card empty">Nothing waits for you.</div>`}
  ${ready.length?`<h2 class="grp">Ready to run: approve or reject (${ready.length})</h2>${ready.map(a=>decisionCard(a,rv.console_decisions)).join("")}`:""}
  ${hand.length?`<h2 class="grp">Fix by hand: no safe playbook (${hand.length})</h2>${hand.map(a=>decisionCard(a,rv.console_decisions)).join("")}`:""}
  ${decidedTable(done,rv,"t_done")}`;}
// ---- Coding: T3 Code (svc/t3code), coding agents on OmniRoute. Read-only here: pairing a device prints a login link, so
// it happens on the host, never in the console; turning T3 Code on or off is on Services.
const T3_STATE={ready:["ready","ok"],error:["error","bad"],disabled:["off","mut"],warning:["warning","warn"]};
function codingPage(d){
  if(d.available===false)return `<div class="card empty">T3 Code is not reachable: ${esc(d.error||"off")}. Turn it on in <button class="lnk" data-act="tab" data-tab="services">Services</button>, or on the host: <span class="mono">docker compose --profile t3code up -d t3code</span> (svc/t3code/README.md).</div>`;
  const xs=d.instances||[],lab=xs.filter(x=>x.lab&&x.enabled),ready=lab.filter(x=>x.state==="ready").length,om=d.omniroute||{},df=d.default||{};
  const row=x=>{const st=T3_STATE[x.state]||[x.state||"not checked yet","warn"];
    const ms=(x.models||[]).map(m=>`<span class="pill mut mono">${esc(m)}</span>`).join(" ")+(x.more_models?` <span class="who">+${esc(x.more_models)} more</span>`:"");
    return `<tr data-r><td><b>${esc(x.name)}</b><br><span class="who mono">${esc(x.id)}</span></td><td>${esc(x.agent)}${x.version?` <span class="who">${esc(x.version)}</span>`:""}</td>
      <td>${ms||'<span class="who">its own</span>'}</td><td>${x.sandboxed?pill("own container","acc"):""}</td><td>${pill(x.enabled?st[0]:"off",x.enabled?st[1]:"mut")}${x.message?`<br><span class="who">${esc(x.message)}</span>`:""}</td></tr>`;};
  const table=(t,rows)=>`<div class="wrap"><table><thead><tr><th>Instance</th><th>Agent</th><th>Models</th><th>Sandbox</th><th>T3's check</th></tr></thead><tbody>${rows.map(row).join("")||emptyRow(5,"none")}</tbody></table></div>`;
  const cmd=d.pair||"docker compose exec t3code lab-t3code pair";
  return `<div class="kpis">${kpi("Agents ready",ready+" / "+lab.length,ready===lab.length&&lab.length?"ok":"warn","on OmniRoute")}${kpi("Sandbox",d.sandbox?"on":"off",d.sandbox?"ok":"","a container per session")}
    ${kpi("Models for its key",om.models_offered||0,om.key?"":"warn",om.key?"OmniRoute's fence":"no OmniRoute key")}${kpi("Default",df.model||"–","",df.instance||"")}</div>
  <div class="card"><h2>${ico("code")} T3 Code <span class="who">${esc(d.version?"T3 "+d.version:"")}${d.started?" · started "+esc(ago(d.started)):""}</span><span class="sp"></span>
    ${d.link?`<a class="b pri" href="${esc(d.link)}" target="_blank" rel="noopener">Open T3 Code ${ico("ext")}</a>`:""}</h2>
    <p>Coding agents for your phone or laptop: Claude Code (one instance per OmniRoute tier), Codex and OpenCode, all on T3 Code's own fenced OmniRoute key. Pick an instance for a thread in T3's model menu${d.sandbox?"; a “sandboxed” one runs the session in its own container with only the project mounted":""}.</p>
    <h3>Pair a device</h3><p>On the lab server, in <span class="mono">deploy/</span>: <span class="mono">${esc(cmd)}</span> <button class="b sm" data-act="copy" data-t="${esc(cmd)}">copy</button><br>
    <span class="who">It prints a one-time link and QR code (5 minutes). That link is a login, so it is never shown here or written to a log. Away from home use your VPN: T3 Code serves plain HTTP on the LAN.</span></p>
    ${d.sandbox?"":`<p class="who">Sandboxes are off. They need the privileged <span class="mono">t3-sandbox</span> profile, which is turned on only on the host (svc/t3code/README.md).</p>`}</div>
  ${hermesCard(d)}${forgejoCard(d)}
  <div class="card"><h2>${ico("services")} The lab's instances <span class="who">rewritten on every start from OmniRoute's tiers and Hermes' profiles</span></h2>${table("lab",xs.filter(x=>x.lab))}</div>
  ${xs.some(x=>!x.lab)?`<div class="card"><h2>Other instances <span class="who">T3's own or yours; its subscription sign-ins are off (the lab uses its OmniRoute key)</span></h2>${table("other",xs.filter(x=>!x.lab))}</div>`:""}`;}
const HERMES_AGENT={code:["Hermes coding agent","t3-hermes: T3's projects at /work, git through T3's logins"],omni:["hermes-omni","the OmniRoute admin agent, in its own box: its chats show in any project"]};
function hermesCard(d){
  const hs=d.hermes||[];
  const body=hs.length?`<div class="wrap"><table><thead><tr><th>Agent</th><th>Bridge</th><th>Profiles (one T3 agent each)</th></tr></thead><tbody>${hs.map(h=>{const a=HERMES_AGENT[h.agent]||[h.agent,""];
    return `<tr data-r><td><b>${esc(a[0])}</b><br><span class="who">${esc(a[1])}</span></td><td>${pill(h.reachable?"reachable":"not reachable",h.reachable?"ok":"warn")}</td>
      <td>${(h.profiles||[]).map(p=>`<span class="pill mut mono">${esc(p)}</span>`).join(" ")||'<span class="who">its container is off</span>'}</td></tr>`;}).join("")}</tbody></table></div>`
    :`<p class="who">No Hermes agent is connected. Set <span class="mono">T3CODE_HERMES=code</span> in <span class="mono">deploy/.env</span> and run the <span class="mono">t3-hermes</span> profile (svc/t3code/README.md).</p>`;
  return `<div class="card"><h2>${ico("code")} Hermes agents <span class="who">driven by T3 over ACP, each keeping its own config, memory, skills and chats</span><span class="sp"></span>
    ${d.hermes_link?`<a class="b" href="${esc(d.hermes_link)}" target="_blank" rel="noopener">Hermes dashboard ${ico("ext")}</a>`:""}</h2>${body}
    <p class="who">Open a Hermes chat in T3 from its model menu; its chats are in T3's Settings › Providers › (the Hermes agent) › Native sessions, per project: import one to continue it there. A new or removed profile shows in T3 within 5 minutes.</p></div>`;}
function forgejoCard(d){
  const f=d.forgejo||{};if(!f.state&&!f.link)return "";
  const ok=f.state==="signed in";
  return `<div class="card"><h2>${ico("code")} Git server <span class="who">Forgejo: T3 Code signs in as <span class="mono">t3code</span> (lab/agents)</span><span class="sp"></span>
    ${f.link?`<a class="b" href="${esc(f.link)}" target="_blank" rel="noopener">Open Forgejo ${ico("ext")}</a>`:""}</h2>
    <p>${pill(f.state||"not set up",ok?"ok":"warn")} <span class="who">T3's Forgejo pull requests, <span class="mono">git push</span> from T3 and the Hermes coding agent use this login. Mirror a repository to or from GitHub in its Forgejo settings.</span></p></div>`;}
// ---- Fixes: the cardinal (svc/cardinal), the lab's AI fixer. It plans; you decide; the agent runs a fixed playbook.
const FX_STATE={waiting:["waiting for you","warn"],running:["running","acc"],failed:["fix failed","bad"],still_present:["ran, still there","bad"],
  steps:["steps for you","warn"],watch:["watch","mut"],analysing:["AI is looking","mut"],fixed:["fixed, verified","ok"],done:["done","ok"],
  reversed:["reversed","mut"],rejected:["rejected","mut"],not_applicable:["AI: not applicable","mut"],resolved:["resolved","ok"],dismissed:["dismissed","mut"]};
const FX_GROUPS=[["Needs your decision",["waiting"]],["Problems",["failed","still_present"]],["Running",["running"]],["Steps for you (no safe automatic fix)",["steps","watch"]],
  ["AI is still looking",["analysing"]],["Done: how it went",["fixed","done","reversed","resolved","rejected"]],["The AI thinks these do not apply",["not_applicable"]],["Dismissed",["dismissed"]]];
const XOPEN=["awaiting","new","expired"];
function fxAction(a,t,pft,can){
  const needPw=Number(a.tier)>=pft,dis=can?"":"disabled",id=esc(a.id);
  const pw=needPw?`<input type="password" id="pw_${id}" placeholder="password (tier ${esc(a.tier)})" autocomplete="current-password" aria-label="your password" ${dis}>`:"";
  const args=Object.entries(a.args||{}).map(([k,v])=>`<dt>${esc(k)}</dt><dd class="mono">${esc(typeof v==="object"?JSON.stringify(v):v)}</dd>`).join("");
  let ctl="";
  if(XOPEN.includes(a.state))ctl=`<div class="row">${pw}<button class="b pri" data-act="fxdecide" data-d="approve" data-id="${id}" ${dis}>Approve and run</button><button class="b dan" data-act="fxdecide" data-d="reject" data-id="${id}" ${dis}>Reject</button>${needPw?"":`<span class="who">tier ${esc(a.tier)}: no password needed</span>`}</div>`;
  else if(a.state==="manual")ctl=`<p class="who">No agent on ${esc(a.host)} can run this (${esc(a.why_not||"manual")}): use the steps above.</p>`;
  else if(a.state==="proposed")ctl=`<p class="who">Handed to the XDR: it asks you on its next cycle (or <button class="lnk" data-act="cycle">run a cycle now</button>).</p>`;
  else if(a.state==="executed"&&a.rollbackable&&!a.reverse)ctl=`<div class="row">${pw}<button class="b" data-act="fxdecide" data-d="reverse" data-id="${id}" ${dis}>${ico("back")} Reverse this fix</button><span class="who">the agent restores what it recorded before the change</span></div>`;
  const rv=a.reverse?`<div class="who">reverse: ${pill(a.reverse.state||"?",a.reverse.state==="executed"?"ok":"warn")}</div>`:"";
  return `<div class="sub"><div class="row"><b><button class="lnk" data-act="host" data-h="${esc(a.host)}">${esc(a.host)}</button></b> <span class="mono">${esc(a.verb)}</span> ${pill(a.state,a.state==="executed"?"ok":a.state==="failed"?"bad":XOPEN.includes(a.state)?"warn":"mut")}
    ${a.verify?pill("re-check: "+a.verify,a.verify==="ok"?"ok":a.verify==="still_present"?"bad":"mut"):""}<span class="who">tier ${esc(a.tier)}</span></div>
    ${args?`<dl class="kv">${args}</dl>`:""}${a.result?`<div class="who">agent: ${esc(a.result)}</div>`:""}${rv}${ctl}<div id="dm_${id}"></div></div>`;}
function taskCard(t,pft,can){
  const st=FX_STATE[t.state]||[t.state,"mut"],ai=t.ai,id=esc(t.id),dis=admin()?"":"disabled";
  const steps=ai&&ai.steps&&ai.steps.length?`<ol class="steps">${ai.steps.map(x=>`<li>${cveLinks(x).replace(/`([^`<]+)`/g,'<code class="mono">$1</code>')}${/[`$|]|\b(sudo|systemctl|docker|apt|ufw|chmod|sed|nano|vi)\b/.test(x)?` <button class="b sm" data-act="copy" data-t="${esc(x.replace(/`/g,""))}">copy</button>`:""}</li>`).join("")}</ol>`:"";
  const aiBox=ai?`<div class="msg"><b>AI (${esc(ai.tier==="escalate"?"Claude, escalated":ai.tier)}${ai.model?" · "+esc(ai.model):""}):</b> ${esc({fix:"fix it",not_applicable:"probably does not apply",watch:"watch it"}[ai.v]||ai.v)} · risk ${esc(ai.risk||"?")}. ${esc(ai.why||"")}${steps}</div>`
    :`<div class="msg">${t.ai_failed?`The local models could not answer yet (${esc(t.ai_failed)} tries)${t.severity==="HIGH"?"; after two, a HIGH case goes to Claude":""}.`:"Waiting for the next AI pass."}</div>`;
  const ctx=(t.context||[]).length?`<div class="who">${(t.context||[]).map(x=>esc(x)).join("<br>")}</div>`:"";
  const items=(t.items||[]).length?`<ul class="who">${t.items.map(x=>`<li>${cveLinks(x)}</li>`).join("")}</ul>`:"";
  const acts=(t.actions||[]).map(a=>fxAction(a,t,pft,can&&admin())).join("");
  const rep=t.report?`<div class="msg ${t.state==="failed"||t.state==="still_present"?"err":"ok"}"><b>How it went</b> <span class="who">(${esc(t.report.by)}, ${esc(ago(t.report.at))})</span>: ${esc(t.report.text)}</div>`:"";
  const fxs=[t.text,(t.hosts||[]).join(" "),t.area,(t.items||[]).join(" "),(ai||{}).why||"",t.state].join(" ").toLowerCase();
  return `<div class="card" id="fx_${id}" data-fxs="${esc(fxs)}"><h2>${sevPill(t.severity)} ${(t.hosts||[]).map(h=>`<button class="lnk" data-act="host" data-h="${esc(h)}">${esc(h)}</button>`).join(", ")||"lab"} <span class="who">${esc(t.area)}</span>
    <span class="sp"></span>${(t.sources||[]).map(x=>pill(x,"mut")).join(" ")} ${pill(st[0],st[1])}</h2>
    <p>${cveLinks(t.text)}</p>${items}${t.fix?`<p class="who">Hint from the finding: ${cveLinks(t.fix)}</p>`:""}${ctx}${aiBox}
    ${acts?`<h3>Proposed fix${(t.actions||[]).length>1?"es":""}</h3>${acts}`:t.refused&&ai&&ai.v==="fix"?`<p class="who">The AI suggested an action no agent may run (${esc(t.refused)}): follow the steps instead.</p>`:""}
    ${rep}<div class="row">${t.state==="dismissed"?`<button class="b sm" data-act="fxop" data-op="restore" data-id="${id}" ${dis}>Restore</button>`:`<button class="b sm" data-act="fxop" data-op="dismiss" data-id="${id}" ${dis}>Dismiss</button>`}
    <button class="b sm" data-act="fxop" data-op="refresh" data-id="${id}" ${dis}>Ask the AI again</button><span class="who">since ${esc(ago(t.created))}</span></div><div id="fm_${id}"></div></div>`;}
function fixesPage(){
  const d=S.fx||{};
  if(d.available===false)return `<div class="card empty">The AI fixer is not reachable: ${esc(d.error||"off")}. Start it with <span class="mono">docker compose --profile cardinal up -d</span> (svc/cardinal/README.md).</div>`;
  const ts=d.tasks||[],c=d.counts||{},x=d.xdr||{},pft=Number(x.password_from_tier||0),p=d.pass||{},u=(d.ai||{}).today||{};
  S.fxn=(c.waiting||0)+(c.failed||0)+(c.still_present||0);
  const tok=Object.values(u).reduce((n,r)=>n+(r.in||0)+(r.out||0),0),calls=Object.values(u).reduce((n,r)=>n+(r.calls||0),0);
  let h=`<div class="kpis">${kpi("Waiting for you",c.waiting||0,c.waiting?"warn":"ok","approve or reject below")}${kpi("Steps for you",(c.steps||0)+(c.watch||0),"","no safe automatic fix")}
    ${kpi("Problems",(c.failed||0)+(c.still_present||0),(c.failed||c.still_present)?"bad":"ok","failed or still there")}${kpi("Fixed",(c.fixed||0)+(c.done||0)+(c.resolved||0),"ok","last 14 days")}
    ${kpi("AI today",calls+" calls",(d.ai||{}).escalations_left===0?"warn":"",tok.toLocaleString()+" tokens · Claude left: "+((d.ai||{}).escalations_left??"–"))}</div>
  <div class="msg">The AI fixer reads what the XDR could not fix automatically, Wazuh's alerts and fresh CVEs, and suggests a fix for each. Nothing runs until you approve it here (or ✅ in Discord for HIGH);
    ${pft>0?`changes of tier ${pft} or more ask for your password, smaller ones do not`:"every decision asks for your password"} (set in labxdr's own config, <span class="mono">approval.console_password_from_tier</span>). The host's agent runs only fixed playbooks, and reports back; a fix it can undo has a <b>Reverse</b> button.
    ${x.console_decisions===false?"<br><b>Console decisions are off in labxdr's config (approval.console).</b>":""}</div>
  <div class="tools"><span class="who">Last pass ${p.at?esc(ago(p.at)):"never"}${p.ok===false?` · <b>failed: ${esc(p.error||"")}</b>`:""}${(p.errors||[]).length?` · ${esc(p.errors.join("; ").slice(0,240))}`:""}</span><span class="sp"></span>
    ${search("fxq","Search fixes…")}<button class="b" data-act="fxpass" ${admin()?"":"disabled"}>Look again now</button></div><div id="fxmsg"></div>`;
  let any=false;
  for(const [title,states] of FX_GROUPS){const xs=ts.filter(t=>states.includes(t.state));if(!xs.length)continue;any=true;
    const fold=["not_applicable","dismissed"].includes(states[0])||states[0]==="fixed";
    h+=fold&&!S.open["fx_"+states[0]]?`<h3><button class="lnk" data-act="expand" data-id="fx_${states[0]}">${esc(title)} (${xs.length}) ▸</button></h3>`
      :`<h3>${fold?`<button class="lnk" data-act="expand" data-id="fx_${states[0]}">${esc(title)} (${xs.length}) ▾</button>`:`${esc(title)} (${xs.length})`}</h3>${xs.map(t=>taskCard(t,pft,x.console_decisions!==false)).join("")}`;}
  if(!any)h+=`<div class="card empty">Nothing to fix: everything the XDR, Wazuh and cve-intel report is handled.</div>`;
  return h;}
const KINDS=["agent","audit","finding","detection","action","approval","backup","alert","container","unit","oom","system"];
function activityPage(a){
  const rows=(a&&(a.rows||a.entries))||[],hosts=hostNames(),f=S.af||{};
  const sel=(k,label,opts)=>`<label class="row who">${esc(label)} <select data-f="af" data-k="${k}"><option value="">all</option>${opts.map(o=>`<option ${o===f[k]?"selected":""}>${esc(o)}</option>`).join("")}</select></label>`;
  const ev=((S.lab||{}).events||{}).events||[];
  return `<div class="card"><h2>${ico("activity")} Activity log <span class="who">the XDR's readable log: agents, audits, findings, detections, approvals, backups, alerts</span></h2>
  <div class="tools">${sel("host","Host",hosts)}${sel("kind","Kind",KINDS)}${sel("severity","Severity",["HIGH","MED","LOW","INFO"])}<span class="sp"></span>${search("t_act","Search the log…")}</div>
  ${a&&a.available===false?`<div class="msg err">${esc(a.error)}</div>`:""}
  <div class="wrap tall"><table id="t_act"><thead><tr>${th("t_act","When",0)}${th("t_act","Host",1)}${th("t_act","Kind",2)}<th>What happened</th></tr></thead><tbody>${rows.map(r=>`<tr data-r><td class="mono nw" data-v="${esc(r.ts)}">${when(r.ts)}</td><td>${r.host&&hosts.includes(r.host)?`<button class="lnk" data-act="host" data-h="${esc(r.host)}">${esc(r.host)}</button>`:esc(r.host)}</td><td>${pill(r.kind,sevCls(r.severity))}</td><td>${cveLinks(r.msg)}</td></tr>`).join("")||emptyRow(4,"Nothing logged for this filter")}</tbody></table><div class="empty hide" data-none="t_act">Nothing matches.</div></div>
  <p class="who">${rows.length} newest entries${Object.values(f).some(x=>x)?" for this filter":""}. Older ones: Grafana → Lab activity.</p></div>
  <div class="card"><h2>${ico("db")} Events <span class="who">lab.event/1 from every producer (backups, recon, camera, the XDR)</span></h2>
  <div class="tools">${search("t_ev","Search events…")}</div>
  <div class="wrap tall"><table id="t_ev"><thead><tr>${th("t_ev","When",0)}${th("t_ev","Source",1)}${th("t_ev","Type",2)}${th("t_ev","Host",3)}<th>Subject</th></tr></thead><tbody>${ev.slice(0,300).map(e=>`<tr data-r><td class="mono nw" data-v="${esc(e.ts)}">${when(e.ts)}</td><td>${esc(e.source)}</td><td>${pill(e.type,/fail|raised|opened/.test(e.type||"")?"warn":"mut")}</td><td>${esc(e.host)}</td><td class="mono">${esc(e.subject)}</td></tr>`).join("")||emptyRow(5,"No events in the window")}</tbody></table><div class="empty hide" data-none="t_ev">Nothing matches.</div></div></div>`;
}
// ---------- security: findings, CVEs (cve-intel), sources
function securityPage(){
  const lab=S.lab||{},f=(lab.headline||{}).findings||{},cs=S.cs||{},wt=cs.watched_tiers||{};
  const seg=[["findings","Findings"],["cves","CVEs"],["sources","CVE sources"]].map(([k,l])=>`<button aria-pressed="${S.sec===k}" class="${S.sec===k?"on":""}" data-act="sec" data-sec="${k}">${esc(l)}${k==="sources"&&(cs.health||{}).misconfigured?` <span class="pill warn">${esc(cs.health.misconfigured)}</span>`:""}</button>`).join("");
  let h=`<div class="kpis">${["HIGH","MED","LOW"].map(s=>kpi(s+" findings",f[s]||0,f[s]?(s==="HIGH"?"bad":s==="MED"?"warn":""):"ok","show them",`data-act="findings" data-sev="${s}"`)).join("")}
  ${["P0","P1","P2"].map(t=>kpi("Watched CVEs "+t,cs.available?(wt[t]??"–"):"–",t==="P0"&&wt[t]?"bad":t==="P1"&&wt[t]?"warn":"",{P0:"act now",P1:"this week",P2:"plan"}[t],cs.available?`data-act="cvetier" data-tier="${t}"`:"")).join("")}</div>
  <div class="tools"><div class="seg" role="group" aria-label="Security view">${seg}</div></div>`;
  if(S.sec==="cves")return h+cveList();
  if(S.sec==="sources")return h+cveSources();
  const fd=S.fd&&S.fd.available!==false?S.fd:null,all=[];
  if(fd)Object.entries(fd).sort().forEach(([host,fs])=>(Array.isArray(fs)?fs:[]).forEach(x=>all.push(Object.assign({host},x))));
  const sev=S.ff.sev||"",shown=sev?all.filter(x=>x.severity===sev):all;
  return h+`<div class="card"><h2>${ico("security")} Findings on every host <span class="who">${shown.length}${sev?" "+esc(sev):""} · rows naming a CVE open its detail</span></h2>
  ${fd?`<div class="tools"><div class="seg" role="group" aria-label="Severity">${["","HIGH","MED","LOW"].map(s=>`<button aria-pressed="${sev===s}" class="${sev===s?"on":""}" data-act="findings" data-sev="${s}" data-stay="1">${s||"All"}</button>`).join("")}</div><span class="sp"></span>${search("t_find","Search findings…")}</div>${findTable("t_find",shown,true)}`
  :`<div class="msg err">${esc((S.fd||{}).error||"findings unavailable")}</div>`}</div>`;
}
const num=(v,d)=>v==null?"–":Number(v).toFixed(d==null?1:d);
function cveList(){
  const cs=S.cs||{},cl=S.cl||{},q=S.cq,items=cl.items||[];
  if(cs.available===false&&cl.available===false)return `<div class="card"><div class="msg err">cve-intel: ${esc(cl.error||cs.error)}</div></div>`;
  const sel=(k,label,opts)=>`<label class="row who">${esc(label)} <select data-f="cq" data-k="${k}">${opts.map(([v,l])=>`<option value="${esc(v)}" ${String(q[k]||"")===v?"selected":""}>${esc(l)}</option>`).join("")}</select></label>`;
  const from=(cl.offset||0)+1,to=(cl.offset||0)+items.length;
  const sorth=(k,l,n)=>`<th class="${n?"n ":""}${q.sort===k||(!q.sort&&k==="priority")?(q.desc==="0"?"asc":"desc"):""}"><button class="srt" data-act="cvesort" data-k="${k}">${esc(l)}</button></th>`;
  return `<div class="card"><h2>${ico("bug")} CVEs <span class="who">from cve-intel · ${esc(cl.total??0)} match · <i>watched</i> = affects software on the lab's watchlist</span></h2>
  <form class="tools" data-form="cve"><input class="search" type="search" name="search" value="${esc(q.search||"")}" placeholder="CVE id, product, vendor, words…" aria-label="Search CVEs"><button class="b" type="submit">${ico("search")} Search</button>
  ${sel("watched","Show",[["true","watched only"],["","everything"]])}${sel("tier","Tier",[["","any"],["P0","P0"],["P1","P1"],["P2","P2"],["P3","P3"]])}
  ${sel("severity","Severity",[["","any"],["CRITICAL","critical"],["HIGH","high"],["MEDIUM","medium"],["LOW","low"]])}${sel("kev","Known exploited",[["","any"],["true","KEV only"]])}</form>
  ${cl.available===false?`<div class="msg err">cve-intel: ${esc(cl.error)}</div>`:""}
  <div class="wrap tall"><table id="t_cvl"><thead><tr>${sorth("cve","CVE")}${sorth("priority","Tier",1)}<th>Title</th><th>Product</th>${sorth("cvss","CVSS",1)}${sorth("epss","EPSS",1)}${sorth("published","Published")}</tr></thead><tbody>
  ${items.map(v=>`<tr class="click" data-act="cveid" data-id="${esc(v.id)}" tabindex="0"><td class="mono nw">${esc(v.cve)}${v.kev?` ${pill("KEV","bad")}`:""}</td><td class="n">${pill(v.tier||"–",tierCls(v.tier))} <span class="who">${esc(v.priority??"")}</span></td>
    <td>${esc(v.title)}${v.rce&&v.rce!=="None"?` <span class="pill mut">${esc(v.rce)}</span>`:""}</td><td>${esc([v.vendor,v.product].filter(Boolean).join(" · ")||v.watch||"–")}</td>
    <td class="n">${v.cvss!=null?`<span class="pill ${sevCls(v.severity)}">${num(v.cvss)}</span>`:"–"}</td><td class="n">${v.epss!=null?pct(v.epss):"–"}</td><td class="who nw">${esc((v.published||"").slice(0,10))}</td></tr>`).join("")||emptyRow(7,q.search?"No CVE matches this search.":"No CVE for this filter.")}
  </tbody></table></div>
  <div class="pager"><span class="who">${items.length?`${from}–${to} of ${esc(cl.total)}`:""}</span><div class="row"><button class="b sm" data-act="cvepage" data-d="-1" ${(cl.offset||0)>0?"":"disabled"}>Previous</button><button class="b sm" data-act="cvepage" data-d="1" ${to<(cl.total||0)?"":"disabled"}>Next</button></div></div></div>
  ${hostCves()}`;
}
function hostCves(){
  const fd=S.fd&&S.fd.available!==false?S.fd:{},rows=[];
  Object.entries(fd).sort().forEach(([h,fs])=>(Array.isArray(fs)?fs:[]).filter(f=>f.area==="cve").forEach(f=>rows.push([h,f])));
  return `<div class="card"><h2>${ico("hosts")} Watched CVEs on your hosts <span class="who">${rows.length}</span></h2>${rows.length?`<div class="wrap"><table><thead><tr><th>Host</th><th>Severity</th><th>CVE and affected software</th></tr></thead><tbody>${rows.map(([h,f])=>{const m=(f.text||"").match(CVE_IN);
    return `<tr ${m?`class="click" data-act="cve" data-cve="${esc(m[1].toUpperCase())}" tabindex="0"`:""}><td class="nw"><b>${esc(h)}</b></td><td>${sevPill(f.severity)}</td><td>${esc(f.text)}</td></tr>`;}).join("")}</tbody></table></div>`
    :`<div class="empty">No watched CVE matches a host yet. ${cvePassNote()}</div>`}</div>`;
}
function cveSources(){
  const cs=S.cs||{},hh=cs.health||{};
  if(cs.available===false)return `<div class="card"><div class="msg err">cve-intel: ${esc(cs.error)}</div></div>`;
  const hc=v=>v==="ok"?"ok":v==="failing"?"bad":v==="misconfigured"||v==="degraded"?"warn":"mut";
  return `<div class="kpis">${kpi("Records",hh.records??"–","")}${kpi("Collector",hh.status||"–",hh.status==="ok"?"ok":"warn")}${kpi("Sources failing",hh.failing??"–",hh.failing?"bad":"ok")}${kpi("Misconfigured",hh.misconfigured??"–",hh.misconfigured?"warn":"ok")}${kpi("Ingest errors",hh.errors??"–",hh.errors?"warn":"ok","since cve-intel started")}</div>
  <div class="card"><h2>${ico("db")} cve-intel sources <span class="who">where the CVE data comes from; sources are configured in svc/cve-intel/config/sources.yaml and deploy/.env</span></h2>
  <div class="wrap"><table><thead><tr><th>Source</th><th>State</th><th>Last success</th><th>Why</th></tr></thead><tbody>${(cs.sources||[]).map(s=>`<tr><td><b>${esc(s.name)}</b><div class="who mono">${esc(s.id)}</div></td><td>${s.enabled===false?pill("off","mut"):pill(s.health||"?",hc(s.health))}</td><td class="who nw">${esc(ago(s.last_ok))}</td><td class="who">${esc(s.why||"")}</td></tr>`).join("")||emptyRow(4,"No sources reported")}</tbody></table></div></div>`;
}
function cvePage(v){
  S.cveTitle=v&&v.cve||"";
  const back=`<div class="tools"><button class="b" data-act="back">${ico("back")} Back</button></div>`;
  if(!v||v.available===false)return back+`<div class="card ${v&&v.missing?"empty":""}">${v&&v.missing?esc(v.error)+". It may be too old or from a source cve-intel does not collect.":`<div class="msg err">cve-intel: ${esc((v||{}).error||"unavailable")}</div>`}</div>`;
  const yes=b=>b==null?"–":b?"yes":"no";
  const aff=(v.affected||[]).filter(a=>Object.values(a).some(x=>x));
  const rng=a=>[a.version_exact?"= "+a.version_exact:"",a.version_start_including?"≥ "+a.version_start_including:"",a.version_end_excluding?"< "+a.version_end_excluding:"",a.version_end_including?"≤ "+a.version_end_including:""].filter(Boolean).join(", ")||a.versions_raw||"";
  const hosts=[];Object.entries(S.fd&&S.fd.available!==false?S.fd:{}).forEach(([h,fs])=>(Array.isArray(fs)?fs:[]).forEach(f=>{if((f.text||"").toUpperCase().includes((v.cve||"#").toUpperCase()))hosts.push([h,f]);}));
  return back+`<div class="kpis">${kpi("Tier",(v.tier||"–")+(v.priority!=null?" · "+v.priority:""),tierCls(v.tier)==="acc"?"":tierCls(v.tier),"priority score 0–100")}
  ${kpi("CVSS",v.cvss!=null?num(v.cvss):"–",sevCls(v.severity)==="mut"?"":sevCls(v.severity),v.severity||"")}${kpi("EPSS",v.epss!=null?pct(v.epss):"–","",v.epss_pct!=null?"percentile "+pct(v.epss_pct):"exploitation in 30 days")}
  ${kpi("Known exploited",v.kev?"yes":"no",v.kev?"bad":"",v.kev_due?"CISA due "+v.kev_due:"CISA KEV")}${kpi("Exploit public",yes(v.exploit),v.exploit?"bad":"")}</div>
  <div class="card"><h2>${ico("bug")} <span class="mono">${esc(v.cve)}</span> ${v.rce&&v.rce!=="None"?pill(v.rce,"warn"):""} ${v.watch?pill("watched: "+v.watch,"acc"):""}</h2>
  <p><b>${esc(v.title||"")}</b></p><div class="desc">${esc(v.description||"No description yet: cve-intel enriches it from NVD.")}</div>
  <h3>Details</h3><dl class="kv"><dt>Vendor / product</dt><dd>${esc([v.vendor,v.product].filter(Boolean).join(" · ")||"–")}</dd><dt>Published</dt><dd>${when(v.published)}</dd><dt>First seen</dt><dd>${when(v.seen)}</dd>
  <dt>Vector</dt><dd class="mono">${esc(v.vector||"–")}</dd><dt>Network / auth needed</dt><dd>${yes(v.network)} / ${yes(v.auth)}</dd>${v.aliases.length?`<dt>Also known as</dt><dd class="mono">${v.aliases.map(esc).join(", ")}</dd>`:""}</dl>
  ${hosts.length?`<h3>On your hosts</h3><div class="row">${hosts.map(([h,f])=>`<button class="pill ${sevCls(f.severity)}" data-act="host" data-h="${esc(h)}">${esc(h)}</button>`).join(" ")}</div>`:""}</div>
  <div class="cols"><div class="card"><h2>${ico("hosts")} Affected and fix</h2>${aff.length?`<div class="wrap"><table><thead><tr><th>Product</th><th>Versions</th><th>Fixed in</th></tr></thead><tbody>${aff.map(a=>`<tr><td>${esc([a.vendor,a.product||a.package_name].filter(Boolean).join(" · ")||"–")}${a.ecosystem?` <span class="who">${esc(a.ecosystem)}</span>`:""}</td><td class="mono">${esc(rng(a))}</td><td class="mono">${esc(a.fixed_version||"–")}</td></tr>`).join("")}</tbody></table></div>`:`<div class="empty">No affected-product data yet.</div>`}
  ${v.fixed.length?`<p><b>Fixed versions:</b> <span class="mono">${v.fixed.map(esc).join(", ")}</span></p>`:""}</div>
  <div class="card"><h2>${ico("ext")} Sources and exploits</h2><ul>${v.sources.map(s=>`<li>${s.url?`<a href="${esc(s.url)}" target="_blank" rel="noopener noreferrer">${esc(s.name)}</a>`:esc(s.name)} <span class="who mono">${esc(s.ext||"")}</span></li>`).join("")}
  ${v.exploits.map(x=>`<li>${pill("exploit","bad")} ${x.url?`<a href="${esc(x.url)}" target="_blank" rel="noopener noreferrer">${esc(x.source||x.url)}</a>`:esc(x.source)} <span class="who">${esc(x.kind||"")}</span></li>`).join("")}</ul>
  ${v.score.length?`<h3>Why this priority</h3><dl class="kv">${v.score.map(c=>`<dt>${esc(c.name)}</dt><dd>${esc(c.value)} / ${esc(c.max)}</dd>`).join("")}</dl>`:""}</div></div>`;
}
// ---------- services, settings, backups, audit
const on=sm=>(sm.deployed||0)-(sm.off||0);   // deployed services that should run (an optional one may be off)
function svcRow(s){
  const ev=s.events||{};const http=s.http?(s.http.up?pill(s.http.ms+" ms","ok"):pill(s.http.error||"down","bad")):"<span class='who'>–</span>";
  const cpu=s.cpu_cores==null?"–":(s.cpu_cores*100).toFixed(1)+"%";const c=s.controls||{};const dis=v=>(!admin()||!c[v])?"disabled":"";
  const row=`<tr data-r id="svc_${esc(s.service)}" class="${S.hl===s.service?"hl":""}"><td><b>${esc(s.service)}</b>${s.protected?" "+pill("protected","mut"):""}${s.optional?" "+pill("optional","mut"):""}<div class="who mono">${esc(s.container||"")}</div></td>
  <td>${pill(s.verdict,vcls(s.verdict))}</td><td>${esc(s.status||s.state)}${s.health?" "+pill(s.health,s.health==="healthy"?"ok":s.health==="unhealthy"?"bad":"warn"):""}</td>
  <td>${http}</td><td class="n" data-l="CPU" data-v="${s.cpu_cores??""}">${cpu}</td><td class="n" data-l="Memory" data-v="${s.mem_bytes??""}">${mb(s.mem_bytes)}${s.mem_limit?`<div class="who">of ${mb(s.mem_limit)}</div>`:""}</td>
  <td class="n" data-l="Crashes" data-v="${ev.crash||0}">${ev.crash?pill(ev.crash,"bad"):0}${ev.oom?" "+pill("OOM "+ev.oom,"bad"):""}</td><td class="who" data-l="Last event">${s.last_event?esc(s.last_event.action)+" "+ago(s.last_event.time):"–"}</td>
  <td class="nw"><button class="b sm" ${dis("restart")} data-act="ctl" data-verb="restart" data-svc="${esc(s.service)}">Restart</button>
    ${s.state==="running"?`<button class="b sm dan" ${dis("stop")} data-act="ctl" data-verb="stop" data-svc="${esc(s.service)}"${s.optional?' data-opt="1"':""}>${s.optional?"Turn off":"Stop"}</button>`:`<button class="b sm${s.optional?" pri":""}" ${dis("start")} data-act="ctl" data-verb="start" data-svc="${esc(s.service)}"${s.optional?' data-opt="1"':""}>${s.optional?"Turn on":"Start"}</button>`}
    <button class="b sm" ${(!admin()||!s.deployed)?"disabled":""} data-act="logs" data-svc="${esc(s.service)}">${S.logs[s.service]?"Hide logs":"Logs"}</button></td></tr>`;
  return row+(S.logs[s.service]?`<tr data-sub><td colspan="9"><pre class="logs">${esc(S.logs[s.service])}</pre></td></tr>`:"");
}
function services(){const o=S.ov||{},sv=o.services||[],sm=o.summary||{};
  return `<div class="kpis">${kpi("Healthy",sm.ok==null?"–":sm.ok+" / "+on(sm),sm.ok===on(sm)?"ok":"warn",sm.off?sm.off+" optional off":"")}${kpi("Not deployed",sv.filter(s=>!s.deployed).length,"","optional profiles")}
  ${kpi("Crashes",sv.reduce((n,s)=>n+((s.events||{}).crash||0),0),sv.some(s=>(s.events||{}).crash)?"bad":"ok","since the console started")}</div>
  <div class="card"><h2>${ico("services")} Services <span class="who">this stack's containers only; the console and its Docker proxy are protected</span></h2>
  ${admin()?"":`<div class="msg">Read-only role: controls are off.</div>`}${(o.docker||{}).ok===false?`<div class="msg err">Docker: ${esc(o.docker.error)}</div>`:""}<div id="cmsg"></div>
  <div class="tools">${search("t_svc","Search services…")}</div>
  <div class="wrap"><table id="t_svc"><thead><tr>${th("t_svc","Service",0)}${th("t_svc","Verdict",1)}<th>Container</th><th>Health check</th>${th("t_svc","CPU",4,1)}${th("t_svc","Memory",5,1)}<th class="n" title="non-zero exits since the console started; a stop or restart is not a crash">Crashes</th><th>Last event</th><th>Control</th></tr></thead>
  <tbody>${sv.map(svcRow).join("")||emptyRow(9,"Docker not reachable")}</tbody></table><div class="empty hide" data-none="t_svc">No service matches.</div></div></div>`;}
function fieldHtml(t,s,eff,ov){
  const k=s.key,e=eff[k]||{},id="f_"+t+"_"+k.replace(/\W/g,"_"),ed=S.edits[t]||{},has=Object.prototype.hasOwnProperty.call(ed,k);
  const val=has?ed[k]:e.value,dis=admin()?"":"disabled";let inp;
  if(s.type==="bool")inp=`<select id="${id}" data-t="${t}" data-k="${esc(k)}" data-ty="bool" ${dis}><option value="true" ${val===true?"selected":""}>on</option><option value="false" ${val===false?"selected":""}>off</option></select>`;
  else if(s.type==="choice")inp=`<select id="${id}" data-t="${t}" data-k="${esc(k)}" data-ty="choice" ${dis}>${s.choices.map(c=>`<option ${c===val?"selected":""}>${esc(c)}</option>`).join("")}</select>`;
  else if(s.type==="order")inp=orderField(t,s,id,val||[],dis);
  else if(s.type==="verbs")inp=`<div>${s.choices.map(c=>`<label class="row"><input type="checkbox" data-t="${t}" data-k="${esc(k)}" data-ty="verbs" value="${esc(c)}" ${(val||[]).includes(c)?"checked":""} ${dis}> <span class="mono">${esc(c)}</span></label>`).join("")}</div>`;
  else if(s.type==="backup_hosts")inp=`<textarea id="${id}" data-t="${t}" data-k="${esc(k)}" data-ty="tiles" ${dis}>${esc(JSON.stringify(val,null,1))}</textarea><small>easier in <button class="lnk" data-act="tab" data-tab="backups">Backups</button></small>`;
  else if(s.type==="tiles")inp=`<textarea id="${id}" data-t="${t}" data-k="${esc(k)}" data-ty="tiles" ${dis}>${esc(JSON.stringify(val,null,1))}</textarea>`;
  else if(s.type==="paths"||s.type==="patterns")inp=`<textarea id="${id}" data-t="${t}" data-k="${esc(k)}" data-ty="lines" ${dis}>${esc((Array.isArray(val)?val:[]).join("\n"))}</textarea><small>one per line · also on <button class="lnk" data-act="tab" data-tab="backups">Backups</button></small>`;
  else inp=`<input id="${id}" data-t="${t}" data-k="${esc(k)}" data-ty="${s.type}" value="${esc(val)}" ${s.type!=="text"?`type="number" step="${s.type==="int"?1:"any"}" min="${s.min}" max="${s.max}"`:""} ${dis}>`;
  const reset=(k in ov)&&admin()?` <button class="b sm" data-act="reset" data-t="${t}" data-k="${esc(k)}" title="remove the console's value: back to the config file / default">reset</button>`:"";
  const meta=[s.help,s.min!=null?s.min+"–"+s.max:""].filter(Boolean).join(" · ");
  return `<div class="field ${has?"changed":""}${s.type==="order"?" wide":""}" data-r data-k="${esc(k)}"><span class="src pill ${e.source==="panel"?"warn":"mut"}" title="where the value comes from">${esc(e.source==="panel"?"console":e.source||"")}</span><label for="${id}" title="${esc(k)}">${esc(s.label)}</label>${inp}${reset}${meta?`<small>${esc(meta)}</small>`:""}</div>`;
}
// The AI providers as an ordered list: use it or not, move it up or down, and whether it works right now (labxdr checks
// each at the start of every cycle: its model list, nothing generated or billed).
const AI_STATE={ok:["works","ok"],no_key:["needs a key","warn"],key_refused:["key refused","bad"],unreachable:["unreachable","bad"],error:["error","bad"]};
const hostOf=u=>{try{return new URL(u).host}catch(e){return u||""}};
function orderField(t,s,id,val,dis){
  const ai=(S.rv||{}).ai||{},pr=ai.providers||{},ed=S.edits[t]||{},edited=Object.prototype.hasOwnProperty.call(ed,s.key);
  const known=ai.endpoints&&ai.endpoints.length?ai.endpoints:(val||[]).map(n=>n.replace(/^-/,""));
  let names,on;
  if(edited){const v=ed[s.key]||[];names=[...v.map(n=>n.replace(/^-/,"")),...known.filter(n=>!v.some(x=>x.replace(/^-/,"")===n))];on=new Set(v.filter(n=>!n.startsWith("-")));}
  else{names=known;on=new Set(ai.use||known);}
  return `${ai.from_env?"":`<div class="msg">Endpoints come from <span class="mono">LAB_AI_ENDPOINTS</span> in deploy/.env; until it is set, labxdr uses its built-in list.</div>`}
  ${(ai.env_errors||[]).map(e=>`<div class="msg err">LAB_AI_ENDPOINTS: ${esc(e)}</div>`).join("")}
  <ol class="order" id="${id}" data-t="${t}" data-k="${esc(s.key)}">${names.map(n=>{const p=pr[n]||{},st=AI_STATE[p.state]||[p.state||"not checked yet","mut"],isOn=on.has(n);
    return `<li data-n="${esc(n)}" class="${isOn?"":"off"}"><label class="row"><input type="checkbox" data-t="${t}" data-k="${esc(s.key)}" data-ty="order" value="${esc(n)}" ${isOn?"checked":""} ${dis}> <b>${esc(n)}</b></label>
      <span class="who mono">${esc(p.api==="anthropic"?"Claude API":hostOf(p.base))}${p.model?" · "+esc(n==="claude"&&ai.claude_model&&p.api==="anthropic"?p.model:p.model):""}${p.external?" · leaves the LAN":""}</span><span class="sp"></span>
      <span class="pill ${isOn?st[1]:"mut"}" title="${esc(p.detail||"")}">${esc(isOn?st[0]:"off")}</span>
      <button class="b sm" data-act="ord" data-d="-1" ${dis} title="try earlier" aria-label="move ${esc(n)} up">↑</button><button class="b sm" data-act="ord" data-d="1" ${dis} title="try later" aria-label="move ${esc(n)} down">↓</button>
      ${isOn&&p.state&&p.state!=="ok"&&p.detail?`<div class="who why">${esc(p.detail)}</div>`:""}</li>`;}).join("")}</ol>
  ${ai.last?`<small>Last note: ${ai.last.ok?`written by <b>${esc(ai.last.provider)}</b>`:`<span class="pill bad">no endpoint answered</span>`} ${esc(ago(ai.last.at))}${(ai.last.skipped||[]).length?` · skipped: ${esc(ai.last.skipped.join("; "))}`:""}</small>`:""}`;
}
const GROUP_HELP={"AI assistant":"Advisory only: it explains, it never approves or changes a fix.","CVEs":"Which known vulnerabilities affect the software your hosts run.",
  "Schedule":"How often the XDR looks.","Requests":"How it asks you to approve fixes.","Chat":"Where notifications go; you decide here, in the console.",
  "Host alerts":"When a host's telemetry raises an alert.","Threat detection":"Runtime detections are tagged with MITRE ATT&CK; these lookups add what the world knows about a flagged file or address.","Backups":"The switches, folders and sizes are on the Backups page.","Activity log":"The XDR's own log."};
function settings(){
  const ts=S.cfg.targets||[];if(!ts.find(v=>v.target===S.st)&&ts.length)S.st=ts[0].target;
  const v=ts.find(x=>x.target===S.st);if(!v)return `<div class="card empty">Nothing to configure.</div>`;
  const t=v.target,groups={};v.settings.forEach(s=>(groups[s.group]=groups[s.group]||[]).push(s));const n=Object.keys(S.edits[t]||{}).length;
  return `<div class="tools"><div class="seg" role="group" aria-label="Service">${ts.map(x=>`<button aria-pressed="${x.target===t}" class="${x.target===t?"on":""}" data-act="st" data-t="${esc(x.target)}">${esc(x.target)}${Object.keys(S.edits[x.target]||{}).length?" •":""}</button>`).join("")}</div><span class="sp"></span>${search("t_set","Find a setting…")}</div>
  <div class="card"><h2>${ico("settings")} ${esc(t)} <span class="who">applied by restarting <b>${esc(v.service)}</b> · version ${esc(v.version||"none")}${v.saved_by?" by "+esc(v.saved_by)+" "+esc(ago(v.saved_at)):""}</span></h2>
    ${v.writable?`<div class="msg err">Cannot save: ${esc(v.writable)}</div>`:""}${admin()?"":`<div class="msg">Read-only role: you can look, not change.</div>`}
    <div id="t_set">${Object.entries(groups).map(([g,ss])=>`<section data-r><h3>${esc(g)}</h3>${GROUP_HELP[g]?`<p class="who">${esc(GROUP_HELP[g])}</p>`:""}<div class="grid">${ss.map(s=>fieldHtml(t,s,v.effective,v.override)).join("")}</div></section>`).join("")}</div>
    <div class="empty hide" data-none="t_set">No setting matches.</div>
    <h3>Not editable here</h3><ul class="who">${v.locked.map(l=>`<li><span class="mono">${esc(l.keys)}</span>: ${esc(l.why)} (change it in the service's config file on the host)</li>`).join("")}</ul>
    <div id="h_${t}"></div>
    <div class="bar-actions"><div id="m_${t}"></div><div class="row"><input id="note_${t}" placeholder="note for the audit log (optional)" maxlength="200" ${admin()?"":"disabled"}>
    <button class="b" data-act="preview" data-t="${t}" ${admin()&&n?"":"disabled"}>Preview ${n?n+" change"+(n>1?"s":""):"changes"}</button>
    <button class="b pri" data-act="save" data-apply="1" data-t="${t}" ${admin()&&n?"":"disabled"}>Save and restart ${esc(v.service)}</button>
    <button class="b" data-act="save" data-t="${t}" ${admin()&&n?"":"disabled"}>Save only</button>
    <button class="b" data-act="discard" data-t="${t}" ${n?"":"disabled"}>Discard edits</button><span class="sp"></span>
    <button class="b" data-act="history" data-t="${t}">History</button></div></div></div>`;
}
function readField(el){
  const t=el.dataset.t,k=el.dataset.k,ty=el.dataset.ty;S.edits[t]=S.edits[t]||{};
  if(ty==="order"){S.edits[t][k]=[...el.closest("ol").querySelectorAll('input[data-ty="order"]')].map(x=>x.checked?x.value:"-"+x.value);
    el.closest("li").classList.toggle("off",!el.checked);}
  else if(ty==="verbs"){S.edits[t][k]=[...document.querySelectorAll(`input[data-ty="verbs"][data-t="${t}"]`)].filter(x=>x.checked).map(x=>x.value);}
  else if(ty==="bool")S.edits[t][k]=el.value==="true";
  else if(ty==="int"||ty==="float")S.edits[t][k]=el.value===""?null:Number(el.value);
  else if(ty==="lines")S.edits[t][k]=el.value.split("\n").map(x=>x.trim()).filter(Boolean);
  else if(ty==="tiles"){try{S.edits[t][k]=JSON.parse(el.value);el.classList.remove("bad");}catch(e){el.classList.add("bad");S.edits[t][k]="(invalid JSON)";}}
  else S.edits[t][k]=el.value;
  el.closest(".field").classList.add("changed");readCount(t);
}
document.addEventListener("change",ev=>{const el=ev.target;if(!el.dataset)return;
  if(el.dataset.t&&el.dataset.k&&el.dataset.ty){readField(el);return;}
  if(el.dataset.f==="af"){S.af[el.dataset.k]=el.value;render();return;}
  if(el.dataset.f==="cq"){S.cq[el.dataset.k]=el.value;S.cq.offset=0;render();return;}});
document.addEventListener("submit",ev=>{const f=ev.target;if(f.dataset&&f.dataset.form==="cve"){ev.preventDefault();S.cq.search=f.elements.search.value.trim();S.cq.offset=0;
  if(/^(CVE-\d{4}-\d{4,}|GHSA-[\w-]+)$/i.test(S.cq.search))S.cq.watched="";render();}});
const msg=(id,html,cls)=>{const e=$(id);if(e){e.innerHTML=`<div class="msg ${cls||""}">${html}</div>`;$("say").textContent=(cls==="err"?"Error: ":"")+e.textContent;}};   // and out loud
const errs=d=>d.errors?Object.entries(d.errors).map(([k,v])=>`<div><span class="mono">${esc(k)}</span>: ${esc(v)}</div>`).join(""):esc(d.error||"failed");
const diffT=ch=>ch.length?`<div class="wrap"><table class="diff"><thead><tr><th>Setting</th><th>Now</th><th>After</th></tr></thead><tbody>${ch.map(c=>`<tr><td class="mono">${esc(c.key)}</td><td class="mono">${esc(JSON.stringify(c.from))}</td><td class="mono">${esc(JSON.stringify(c.to))}${c.reset?" (reset)":""}</td></tr>`).join("")}</tbody></table></div>`:"no changes";
document.addEventListener("keydown",ev=>{if(ev.key!=="Enter"&&ev.key!==" ")return;const b=ev.target;if(b&&b.dataset&&b.dataset.act&&(b.tagName==="TR"||b.tagName==="DIV")){ev.preventDefault();b.click();}});
document.addEventListener("click",async ev=>{
  const b=ev.target.closest("[data-act]");if(!b||b.disabled)return;
  const inner=ev.target.closest("a[href],button,input,select,label,textarea");if(inner&&inner!==b&&b.contains(inner))return;   // a link or control inside a clickable card/row
  const a=b.dataset.act,t=b.dataset.t;
  if(b.tagName==="A"||b.tagName==="BUTTON")ev.preventDefault();
  if(a==="tab"){S.hl=null;go(b.dataset.tab);return;}
  if(a==="host"){go("host/"+encodeURIComponent(b.dataset.h));return;}
  if(a==="hostlog"){S.af={host:b.dataset.h};go("activity");return;}
  if(a==="act"){S.focus="act_"+b.dataset.id;go(LANE_PAGE[b.dataset.lane]||"actions");return;}
  if(a==="svc"){S.hl=b.dataset.svc;S.focus="svc_"+b.dataset.svc;go("services");return;}
  if(a==="findings"){S.ff={sev:b.dataset.sev||""};S.sec="findings";if(b.dataset.stay){render();return;}go("security/findings");return;}
  if(a==="cvetier"){S.cq={watched:"true",tier:b.dataset.tier};go("security/cves");return;}
  if(a==="sec"){go("security/"+b.dataset.sec);return;}
  if(a==="cve"){go("cve/"+encodeURIComponent(b.dataset.cve));return;}
  if(a==="cveid"){go("cve/"+encodeURIComponent(b.dataset.id));return;}
  if(a==="cvepage"){S.cq.offset=Math.max(0,(Number(S.cq.offset)||0)+Number(b.dataset.d)*((S.cl||{}).limit||50));render();return;}
  if(a==="cvesort"){const k=b.dataset.k,cur=S.cq.sort||"priority";S.cq.desc=cur===k&&S.cq.desc!=="0"?"0":"1";S.cq.sort=k;S.cq.offset=0;render();return;}
  if(a==="back"){go(S.prev&&!S.prev.startsWith("cve/")?S.prev:"security/cves");return;}
  if(a==="scroll"){const e=$(b.dataset.to);if(e){e.scrollIntoView({behavior:"smooth",block:"center"});e.classList.remove("flash");void e.offsetWidth;e.classList.add("flash");}return;}
  if(a==="sort"){const id=b.dataset.tid,c=Number(b.dataset.col),s=S.sort[id];S.sort[id]={col:c,num:!!b.dataset.num,dir:s&&s.col===c?-s.dir:(b.dataset.num?-1:1)};sortT(id);return;}
  if(a==="expand"){const id=b.dataset.id;S.open[id]=!S.open[id];render();return;}
  if(a==="st"){S.st=t;render();return;}
  if(a==="bkt"){S.bkt=b.dataset.k;$("main").innerHTML=backups();applyTables();return;}
  if(a==="bxsel"){const id=b.dataset.id,n=bxNode(id);if(!n)return;bxSelect(id,!b.dataset.open&&b.classList.contains("tr"));const r=$("bx_"+id);if(r)r.focus();return;}
  if(a==="bkexcl"){const k="backup.full_exclude",cur=(bkSetting(k)||[]).slice();if(!cur.includes(b.dataset.p))cur.push(b.dataset.p);S.bkSet=S.bkSet||{};S.bkSet[k]=cur;
    S.bkt="incl";$("main").innerHTML=backups();applyTables();msg("bkmsg",`added <span class="mono">${esc(b.dataset.p)}</span> to what full backups leave out: save to apply`);return;}
  if(a==="bkadd"){const h=$("bkhost").value.trim().toLowerCase();if(!/^[a-z0-9][a-z0-9_.-]{0,62}$/.test(h)){msg("bkmsg","not a host name","err");return;}
    const w=bkWant();w[h]=w[h]||{};$("main").innerHTML=backups();applyTables();return;}
  if(a==="bksrc"){const h=b.dataset.h,k="backup.desktop_source",w=bkWant(),old=bkSetting(k)||"";S.bkSet=S.bkSet||{};
    if(h===(((S.bk||{}).setting||{})[k]||""))delete S.bkSet[k];else S.bkSet[k]=h;
    w[h]=w[h]||{};if(!w[h].desktop)w[h].desktop=true;     // a source with the look switched off would publish nothing
    $("main").innerHTML=backups();applyTables();
    msg("bkmsg",`<b>${esc(h)}</b> becomes the desktop look's source${old&&(w[old]||{}).desktop?`; <b>${esc(old)}</b> will copy it instead of publishing its own`:""}. Save to apply.`);return;}
  if(a==="bkdiscard"){S.bkEdit=null;S.bkSet={};$("main").innerHTML=backups();applyTables();return;}
  if(a==="bksave"){const settings=Object.assign({},S.bkSet||{});
    if(bkHostsChanged()){const w=bkWant();for(const h of Object.keys(w)){if(!Object.values(w[h]).some(x=>x)&&!((S.bk.setting||{})["backup.hosts"]||{})[h])delete w[h];}settings["backup.hosts"]=w;}
    if(!Object.keys(settings).length){msg("bkmsg","no changes");return;}
    const pre=await api("/api/config/labxdr/validate",{body:{settings}});if(!pre.ok){msg("bkmsg",errs(pre.data),"err");return;}
    if(!pre.data.changes.length){msg("bkmsg","no changes");return;}
    if(!confirm(`Save ${pre.data.changes.length} backup change${pre.data.changes.length>1?"s":""} and restart labxdr? What changes on a host then waits for your approval in Lab changes.`))return;
    const r=await api("/api/config/labxdr",{body:{settings,note:"backups page",expect:S.bk.version||"",apply:true}});
    if(!r.ok){msg("bkmsg",errs(r.data),"err");return;}
    S.bkSet={};await render();msg("bkmsg",`saved version ${esc(r.data.version)}. `+(r.data.applied?`labxdr restarted: approve each host's change in <button class="lnk" data-act="tab" data-tab="changes">Lab changes</button>; the agents apply it on their next poll.`:esc(r.data.apply_detail||"")),"ok");return;}
  if(a==="logout"){await api("/api/logout",{body:{}});S=Object.assign(S,{role:null,csrf:null,edits:{},logs:{},af:{},q:{},open:{},newcl:null});$("main").innerHTML="";chatReset();showLogin();return;}
  if(a==="nav"){navOpen(!document.body.classList.contains("navopen"));return;}
  if(a==="skip"){$("main").focus();return;}
  if(a==="theme"){try{localStorage.setItem("lab-theme",document.documentElement.dataset.theme==="light"?"dark":"light");}catch(e){}THEME();return;}
  if(a==="copy"){const t=b.dataset.t||"";b.textContent=await copyText(t)?"copied":"select it";setTimeout(()=>{b.textContent="copy";},1500);return;}
  if(a==="decide"){const id=b.dataset.id,d=b.dataset.d,pw=$("pw_"+id),act=((S.rv||{}).actions||[]).find(x=>x.id===id)||{};
    if((!pw||!pw.value)&&Number(act.tier)>=Number((S.rv||{}).password_from_tier||0)){msg("dm_"+id,"enter your password to "+esc(d),"err");if(pw)pw.focus();return;}
    if(!confirm(`${d==="approve"?"Approve and run":d==="reject"?"Reject":"Request a rollback of"} this change?`))return;
    b.disabled=true;const r=await api("/api/xdr/decide",{body:{id,decision:d,password:pw?pw.value:""}});if(pw)pw.value="";
    msg("dm_"+id,esc(r.data.detail||r.data.error||""),r.ok?"ok":"err");if(r.ok)setTimeout(render,1200);else b.disabled=false;return;}
  if(a==="fxdecide"){const id=b.dataset.id,d=b.dataset.d,pw=$("pw_"+id);
    if(pw&&!pw.value){msg("dm_"+id,"this change needs your password","err");pw.focus();return;}
    if(!confirm(d==="approve"?"Approve this fix? The host's agent runs it on its next poll.":d==="reject"?"Reject this fix?":"Reverse this fix? The agent restores what it recorded before the change."))return;
    b.disabled=true;const r=await api("/api/xdr/decide",{body:{id,decision:d,password:pw?pw.value:""}});if(pw)pw.value="";
    msg("dm_"+id,esc(r.data.detail||r.data.error||""),r.ok?"ok":"err");if(r.ok)setTimeout(render,1500);else b.disabled=false;return;}
  if(a==="fxop"){const id=b.dataset.id,op=b.dataset.op;b.disabled=true;const r=await api("/api/cardinal/task",{body:{id,op}});
    msg("fm_"+id,esc(r.data.detail||r.data.error||""),r.ok?"ok":"err");if(r.ok)setTimeout(render,600);else b.disabled=false;return;}
  if(a==="fxpass"){const r=await api("/api/cardinal/pass",{body:{}});msg("fxmsg",r.ok?"The AI fixer looks again now: this page refreshes by itself.":esc(r.data.error||"failed"),r.ok?"ok":"err");return;}
  if(a==="hostaudit"){const r=await api("/api/xdr/ops",{body:{op:"audit",host:b.dataset.h}});msg("hmsg",r.ok?`Audit of ${esc(b.dataset.h)} queued: its agent runs it on its next poll.`:esc(r.data.error||"failed"),r.ok?"ok":"err");return;}
  if(a==="runbackup"){const h=b.dataset.h,m=b.dataset.m;if(!confirm(`Run the ${m} backup on ${h} now? It fires the schedule you already approved, immediately.`))return;
    b.disabled=true;const r=await api("/api/xdr/ops",{body:{op:"backup_run",host:h,mode:m}});
    msg("bkmsg",r.ok?`${esc(m)} backup on ${esc(h)} started: the host runs it on its next poll (follow it in Activity).`:esc(r.data.error||"failed"),r.ok?"ok":"err");if(!r.ok)b.disabled=false;return;}
  if(a==="usetoken"){const tm=$("lf_user").classList.toggle("hide");$("lf_tok").classList.toggle("hide");b.textContent=tm?"Use the username and password instead":"Use an access token instead";return;}
  if(a==="ctl"){const svc=b.dataset.svc,v=b.dataset.verb;
    if(b.dataset.opt){if(!confirm(v==="start"?`Turn ${svc} on? It starts with the services it needs.`:`Turn ${svc} off? It stays off until you turn it on.`))return;}
    else if(v==="stop"){if(prompt(`Stop ${svc}? It stays stopped until you start it. Type the service name to confirm:`)!==svc)return;}
    else if(!confirm(`${v} ${svc}?`))return;
    b.disabled=true;msg("cmsg",`${esc(v)} ${esc(svc)}…`);const r=await api(`/api/services/${encodeURIComponent(svc)}/${v}`,{body:{}});
    msg("cmsg",esc(r.data.detail||r.data.error||""),r.ok?"ok":"err");setTimeout(render,1500);return;}
  if(a==="logs"){const svc=b.dataset.svc;if(S.logs[svc]){delete S.logs[svc];render();return;}
    const r=await api(`/api/services/${encodeURIComponent(svc)}/logs?tail=300`);S.logs[svc]=r.ok?r.data.lines.join("\n")||"(no log lines)":(r.data.error||"failed");render();return;}
  if(a==="reset"){S.edits[t]=S.edits[t]||{};S.edits[t][b.dataset.k]=null;b.closest(".field").classList.add("changed");b.textContent="will reset";readCount(t);return;}
  if(a==="discard"){delete S.edits[t];render();return;}
  if(a==="ord"){const li=b.closest("li"),to=+b.dataset.d<0?li.previousElementSibling:li.nextElementSibling;if(!to)return;
    if(+b.dataset.d<0)to.before(li);else to.after(li);readField(li.querySelector("input"));b.focus();return;}
  if(a==="preview"){const r=await api(`/api/config/${t}/validate`,{body:{settings:S.edits[t]||{}}});msg("m_"+t,r.ok?diffT(r.data.changes):errs(r.data),r.ok?"":"err");return;}
  if(a==="save"){const v=S.cfg.targets.find(x=>x.target===t);const apply=!!b.dataset.apply;
    const pre=await api(`/api/config/${t}/validate`,{body:{settings:S.edits[t]||{}}});if(!pre.ok){msg("m_"+t,errs(pre.data),"err");return;}
    if(!pre.data.changes.length){msg("m_"+t,"no changes");return;}
    if(!confirm(`Save ${pre.data.changes.length} change(s) to ${t}${apply?" and restart "+v.service:""}?`))return;
    const r=await api(`/api/config/${t}`,{body:{settings:S.edits[t]||{},note:$("note_"+t).value,expect:v.version||"",apply:apply}});
    if(!r.ok){msg("m_"+t,errs(r.data),"err");return;}delete S.edits[t];await render();
    msg("m_"+t,`Saved version ${esc(r.data.version)}: ${esc(r.data.changed.join(", "))}. `+(r.data.applied?`${esc(r.data.restart)} restarted.`:apply?esc(r.data.apply_detail||""):`It takes effect when ${esc(r.data.restart)} restarts.`),"ok");return;}
  if(a==="history"){const r=await api(`/api/config/${t}/history`);const hs=r.data.history||[];
    $("h_"+t).innerHTML=`<h3>History</h3>`+(hs.length?`<div class="wrap"><table><thead><tr><th>Version</th><th>By</th><th>When</th><th>Changed</th><th>Note</th><th></th></tr></thead><tbody>${hs.map(h=>`<tr><td class="mono">${esc(h.version)}</td><td>${esc(h.by)}</td><td class="nw">${when(h.at)}</td><td class="mono">${esc((h.changed||[]).join(", "))}${h.restored_from?" (restore of "+esc(h.restored_from)+")":""}</td><td>${esc(h.note)}</td><td><button class="b sm" data-act="restore" data-t="${t}" data-v="${esc(h.version)}" ${admin()?"":"disabled"}>Restore</button></td></tr>`).join("")}</tbody></table></div>`:"<p class='who'>No saved versions yet.</p>");
    $("h_"+t).scrollIntoView({block:"nearest"});return;}
  if(a==="restore"){const v=S.cfg.targets.find(x=>x.target===t);if(!confirm(`Restore ${t} to ${b.dataset.v} and restart ${v.service}?`))return;
    const r=await api(`/api/config/${t}/restore`,{body:{version:b.dataset.v,expect:v.version||"",apply:true}});
    if(!r.ok){msg("m_"+t,errs(r.data),"err");return;}await render();msg("m_"+t,`Restored as ${esc(r.data.version)}. `+(r.data.applied?esc(r.data.restart)+" restarted.":esc(r.data.apply_detail||"")),"ok");return;}
  if(a==="cycle"){const r=await api("/api/xdr/ops",{body:{op:"cycle"}});msg("xmsg",r.ok?`Queued ${esc(r.data.queued)}${r.data.host?" for "+esc(r.data.host):""}: the controller picks it up within about 20 s (follow it in Activity).`:esc(r.data.error||"failed"),r.ok?"ok":"err");return;}
});
function readCount(t){const n=Object.keys(S.edits[t]||{}).length;document.querySelectorAll(`.bar-actions button[data-t="${t}"]`).forEach(x=>{if(x.dataset.act!=="history")x.disabled=!admin()||!n;});
  const pv=document.querySelector(`.bar-actions [data-act="preview"]`);if(pv)pv.textContent=`Preview ${n} change${n>1?"s":""}`;}
// ---------- backups: hosts, what's included, schedules & retention, sizes, browse
const BK_MODES=[["claude","Claude Code","settings, skills, agents, MCP, CLAUDE.md and project memory (~/.claude/projects/*/memory, ~/.basic-memory)"],
  ["full","Full home","the whole home folder, minus caches, package trees and model weights, and whatever you leave out on What's included"],
  ["desktop","Desktop look","the source host publishes its i3 / polybar / theme / terminal look; the others copy it, each user picking the parts in lab-desktop"],
  ["sync","Home sync","the folders you choose stay in step on every host with sync on: nothing is ever deleted, and a file changed on two hosts keeps both versions"]];
const BK_TABS=[["hosts","Hosts"],["incl","What's included"],["sched","Schedules & retention"],["sizes","Sizes"],["browse","Browse"]];
const SCHED_HELP={hourly:"every hour",daily:"every night at 02:30",weekly:"Sundays at 03:30"};
const bytes=b=>{if(b==null||b===""||isNaN(b))return"–";const u=["B","KB","MB","GB","TB","PB"];let i=0,v=Number(b);while(v>=1024&&i<u.length-1){v/=1024;i++;}return (i?v.toFixed(v<10?1:0):String(v))+" "+u[i];};
const cnt=n=>n==null?"–":Number(n).toLocaleString();
const bkHas=k=>Object.prototype.hasOwnProperty.call(S.bkSet||{},k);
const bkSetting=k=>bkHas(k)?S.bkSet[k]:((S.bk||{}).setting||{})[k];
const bkWant=()=>{if(!S.bkEdit)S.bkEdit=JSON.parse(JSON.stringify(((S.bk||{}).setting||{})["backup.hosts"]||{}));return S.bkEdit;};
const bkHostsChanged=()=>!!S.bkEdit&&JSON.stringify(S.bkEdit)!==JSON.stringify(((S.bk||{}).setting||{})["backup.hosts"]||{});
const bkDirty=()=>bkHostsChanged()||Object.keys(S.bkSet||{}).length>0;
const bkX=()=>{const x=(S.bk||{}).xdr||{};return x.available===false?null:x;};
const bkHosts=()=>{const b=S.bk||{},x=bkX()||{};return [...new Set([...(b.hosts||[]),...Object.keys(x.hosts||{}),...Object.keys(bkWant())])].sort();};
function backups(){
  const b=S.bk||{},x=bkX(),tab=S.bkt||"hosts",hs=(x&&x.hosts)||{};
  let on=0,cur=0,fail=0;Object.values(hs).forEach(h=>Object.values(h.modes||{}).forEach(m=>{if(m.want)on++;if(m.want&&m.current)cur++;if(m.last&&m.last.ok===false)fail++;}));
  const st=(x||{}).storage;
  const srv=b.server?(b.server.up?pill("backup server up","ok"):pill("backup server not answering: start the backup profile","bad")):pill("no backup server configured","warn");
  const body=tab==="incl"?bkIncluded():tab==="sched"?bkSchedules():tab==="sizes"?bkSizes():tab==="browse"?bkBrowse():bkHostsTab();
  const saveBar=["hosts","incl","sched"].includes(tab)?`<div class="bar-actions"><div id="bkmsg"></div><div class="row"><button class="b pri" data-act="bksave" ${admin()?"":"disabled"}>Save and restart labxdr</button><button class="b" data-act="bkdiscard">Discard</button>
    <span id="bkdirty" class="pill warn ${bkDirty()?"":"hide"}">unsaved changes</span><span class="sp"></span><span class="who">Each change becomes a request in <button class="lnk" data-act="tab" data-tab="changes">Lab changes</button>; the hosts change only after you approve it.</span></div></div>`:"";
  return `<div class="kpis">${kpi("Switched on",on,"","host × kind")}${kpi("Running as set",cur+" / "+on,cur===on?"ok":"warn","scheduled with the current settings")}${kpi("Last run failed",fail,fail?"bad":"ok")}
    ${kpi("Stored on the server",st?bytes(st.total):"–","",st?Object.keys(st.repos||{}).length+" repositories, measured "+ago(st.time):"measured hourly once the server answers")}</div>
  <div class="card"><h2>${ico("backups")} Backups <span class="sp"></span>${srv} ${x?"":pill("XDR detail unavailable: "+(((b.xdr||{}).error)||"labxdr"),"warn")}</h2>
  <div class="tools"><div class="seg" role="group" aria-label="Backups view">${BK_TABS.map(([k,l])=>`<button aria-pressed="${k===tab}" class="${k===tab?"on":""}" data-act="bkt" data-k="${k}">${esc(l)}</button>`).join("")}</div></div>
  ${admin()?"":`<div class="msg">Read-only role: you can look, not change${tab==="browse"?" (browsing needs the admin role)":""}.</div>`}
  ${body}${saveBar}</div>`;}
function bkLast(m){if(!m||!m.last)return"";const l=m.last;
  return `${pill(l.ok?"last run ok":"last run FAILED",l.ok?"ok":"bad")} <span class="who" title="${esc(l.note||"")}">${esc(ago(l.time))}${l.bytes?" · "+bytes(l.bytes):""}${l.files?" · "+cnt(l.files)+" files":""}</span>${!l.ok&&l.note?`<div class="who">${esc(l.note)}</div>`:""}`;}
// the desktop look needs a source that publishes: say so when none is picked, or the picked one has it switched off
function bkSrcNote(){const src=bkSetting("backup.desktop_source")||"",want=bkWant(),on=Object.keys(want).filter(h=>want[h].desktop);
  if(!on.length||(src&&(want[src]||{}).desktop))return "";
  return `<div class="msg err" id="bksrcnote">${src?`<b>${esc(src)}</b> is the desktop look's source but has Desktop look off, so it publishes nothing`:"Desktop look is on, but no source host is picked, so nothing is copied"}: press <b>Make source</b> beside the host the others should copy.</div>`;}
// where the request for a difference stands: a link to its card, never "waiting for you" about something that is not
function bkAsk(st,what){const q=st.request;
  if(!q)return pill("request follows at the next check","mut");
  const [t,c]={approved:["approved: waiting for the host","acc"],dispatched:["approved: waiting for the host","acc"],manual:["the host cannot do it yet","warn"],rejected:[what+" rejected","mut"],
    failed:[what+" failed","bad"],refused:[what+" refused by the host","bad"],rolled_back:["undone","mut"],executed:["applied: checking","acc"]}[q.state]||[what+" waits for your approval","warn"];
  return `<button class="pill ${c}" data-act="act" data-lane="lab" data-id="${esc(q.id)}">${esc(t)}</button>`;}
function bkHostsTab(){
  const b=S.bk||{},x=bkX()||{},set=b.setting||{},want=bkWant(),src=bkSetting("backup.desktop_source")||"",dis=admin()?"":"disabled",hosts=bkHosts();
  const cell=(h,m)=>{const v=(want[h]||{})[m],saved=((set["backup.hosts"]||{})[h]||{})[m],st=(((x.hosts||{})[h]||{}).modes||{})[m]||{},def=bkSetting("backup.schedule."+m)||"daily";
    const val=v===true?"on":(v||"off");let info="";
    if(st.scheduled&&v&&st.current)info+=pill("scheduled "+st.scheduled,"ok")+(admin()?` <button class="b sm" data-act="runbackup" data-h="${esc(h)}" data-m="${esc(m)}" title="run this backup now instead of waiting for the schedule">Run now</button>`:"");
    else if(st.scheduled&&!v)info+=saved?pill("save to remove","warn"):bkAsk(st,"removal");
    else if(v&&JSON.stringify(v)===JSON.stringify(saved))info+=bkAsk(st,"change");
    else if(v)info+=pill("save to apply","mut");
    const role=m==="desktop"?(h===src?"source: the others copy this host":v&&src?"copies "+src:""):m==="sync"&&v?"with every sync host":"";
    const mk=m==="desktop"&&h!==src&&admin()?` <button class="b sm" data-act="bksrc" data-h="${esc(h)}" title="publish the desktop look from ${esc(h)}; every other host with Desktop look on copies it">Make source</button>`:"";
    return `<td data-l="${esc(m)}"><select data-bkh="${esc(h)}" data-m="${m}" aria-label="${esc(m)} backup for ${esc(h)}" ${dis}>
      <option value="off" ${val==="off"?"selected":""}>off</option><option value="on" ${val==="on"?"selected":""}>on (${esc(def)})</option>
      ${["hourly","daily","weekly"].map(s=>`<option value="${s}" ${val===s?"selected":""}>${s} (this host)</option>`).join("")}</select>
      ${role?`<span class="who"> ${esc(role)}</span>`:""}${mk}<div>${info}</div><div>${bkLast(st)}</div></td>`;};
  const xh=x.hosts||{};
  return `${bkSrcNote()}<p class="who">Choose what each host keeps, then save. Backups go encrypted to the lab's backup server (restic). A host needs restic and an agent with the <span class="mono">backup.schedule</span> playbook; on Linux the installer sets both up.
    ${x.sync_problem?`<span class="pill warn">home sync: ${esc(x.sync_problem)}</span>`:""}</p>
  <div class="wrap"><table id="t_bkh"><thead><tr><th>Host</th>${BK_MODES.map(([m,l,d])=>`<th title="${esc(d)}">${esc(l)}</th>`).join("")}</tr></thead><tbody>
  ${hosts.length?hosts.map(h=>{const r=xh[h]||{};return `<tr data-r><td><button class="lnk" data-act="host" data-h="${esc(h)}"><b>${esc(h)}</b></button>
    ${r.agent===false||!(b.hosts||[]).includes(h)&&!r.agent?`<div class="who">no agent seen yet</div>`:""}${r.ready===false?`<div class="who" title="${esc(r.why||"")}">${pill("cannot back up yet","warn")} ${esc(r.why||"")}</div>`:""}</td>
    ${BK_MODES.map(([m])=>cell(h,m)).join("")}</tr>`;}).join(""):emptyRow(5,"No hosts yet: enroll an agent, or add a host below")}</tbody></table></div>
  <h3>What each kind keeps</h3><dl class="kv">${BK_MODES.map(([m,l,d])=>`<dt>${esc(l)}</dt><dd class="who">${esc(d)}</dd>`).join("")}</dl>
  <div class="row"><input id="bkhost" placeholder="add a host, e.g. laptop" maxlength="63" aria-label="host name" ${dis}><button class="b" data-act="bkadd" ${dis}>Add host</button></div>`;}
const bkLines=v=>(Array.isArray(v)?v:[]).join("\n");
function bkField(k,label,help,kind,extra){const v=bkSetting(k),dis=admin()?"":"disabled",ch=bkHas(k)?" changed":"";
  let inp;
  if(kind==="lines")inp=`<textarea data-bkset="${esc(k)}" data-ty="lines" ${dis} aria-label="${esc(label)}">${esc(bkLines(v))}</textarea>`;
  else if(kind==="int")inp=`<input type="number" step="1" min="${extra.min}" max="${extra.max}" data-bkset="${esc(k)}" data-ty="int" value="${esc(v)}" ${dis} aria-label="${esc(label)}">`;
  else if(kind==="choice")inp=`<select data-bkset="${esc(k)}" data-ty="text" ${dis} aria-label="${esc(label)}">${extra.choices.map(c=>`<option value="${esc(c)}" ${c===v?"selected":""}>${esc(extra.labels?extra.labels[c]||c:c)}</option>`).join("")}</select>`;
  return `<div class="field${ch}"><label>${esc(label)}</label>${inp}${help?`<small>${help}</small>`:""}</div>`;}
function bkIncluded(){
  const x=bkX()||{},hs=x.hosts||{},d=x.defaults||{},hosts=bkHosts(),cap=Number(bkSetting("backup.sync_max_mb")||2048)*1048576;
  const syncHosts=hosts.filter(h=>(bkWant()[h]||{}).sync);
  const syncRows=syncHosts.map(h=>{const u=(hs[h]||{}).usage||{},sy=u.sync||{},tot=Object.values(sy).reduce((a,b)=>a+b,0);
    return `<tr data-r><td><b>${esc(h)}</b></td><td>${Object.keys(sy).length?Object.entries(sy).map(([p,n])=>`<span class="mono">${esc(p)}</span> ${bytes(n)}`).join("<br>"):"<span class='who'>measured after the first sync run</span>"}</td>
      <td class="n">${bytes(tot)}</td><td>${bar(cap?tot/cap:0,0.75,1)}<span class="who">${tot>cap?"over the cap: it will not publish":Math.round(100*tot/cap)+"% of the cap"}</span></td></tr>`;}).join("");
  const srcOpts=[...new Set(["",bkSetting("backup.desktop_source")||"",...hosts])];
  return `<p class="who">What each kind of backup takes from a host's home. Saving turns every change into a request per host; the agent applies it once you approve.</p>
  <div class="cols"><section><h3>${ico("backups")} Home sync</h3>
    <p class="who">These folders, under each home, are kept the same on every host with sync on. Each run first takes in what the other hosts changed, then publishes its own. <b>Nothing is ever deleted</b>: a file removed on one host stays on the others. A file changed on two hosts keeps the newer under its name and the other beside it as <span class="mono">name.sync-conflict-HOST-TIME</span>. Anything replaced is kept in <span class="mono">~/.local/state/lab-backup/sync-previous</span>.</p>
    <div class="grid">${bkField("backup.sync_paths","Folders kept in sync","one per line, relative to home (Documents, Projects/notes). Never synced: <span class='mono'>"+esc((d.deny||[]).slice(0,8).join(" "))+" …</span>","lines")}
    ${bkField("backup.sync_exclude","Never synced","one per line: a name (matches anywhere, e.g. node_modules, *.iso) or a path inside a sync folder","lines")}
    ${bkField("backup.sync_max_mb","Largest set (MB)","a host whose sync folders add up to more does not publish (it still takes the others')","int",{min:1,max:102400})}</div>
    <h3>Sync folders per host</h3><div class="wrap"><table><thead><tr><th>Host</th><th>Folders</th><th class="n">Total</th><th>Against the cap</th></tr></thead><tbody>${syncRows||emptyRow(4,"No host has sync switched on yet (Hosts tab).")}</tbody></table></div></section>
  <section><h3>${ico("db")} Full home</h3>
    <p class="who">Everything in the home folder except caches, package-manager trees, containers, model weights (<span class="mono">*.gguf *.safetensors *.ckpt</span>), ISO images and folders marked as caches (CACHEDIR.TAG): svc/backup's <span class="mono">full.exclude</span>. Leave out more here, or pick folders on the Sizes tab.</p>
    <div class="grid">${bkField("backup.full_exclude","Also leave out","one per line: a name (matches anywhere, e.g. *.iso, Downloads) or <span class='mono'>/Folder</span> for one folder at the top of home","lines")}</div>
    <h3>${ico("settings")} Desktop look</h3>
    <div class="grid">${bkField("backup.desktop_source","Look comes from host","its i3, polybar, picom, rofi, terminal and theme config goes to every other host with Desktop look on (credentials are redacted first); each user picks the parts to apply with <span class='mono'>lab-desktop</span>. The source needs Desktop look on too: <i>Make source</i> on the Hosts tab does both","choice",{choices:srcOpts,labels:{"":"(none)"}})}</div>
    <h3>${ico("bug")} Claude Code</h3><p class="who">Fixed set: settings, skills, agents, plugin manifests, MCP config, CLAUDE.md, project memory and ~/.basic-memory. Secrets are redacted; transcripts are never taken.</p></section></div>`;}
function bkSchedules(){
  const k=bkSetting,ch=["hourly","daily","weekly"],labels=Object.fromEntries(ch.map(c=>[c,c+" ("+SCHED_HELP[c]+")"]));
  return `<p class="who">When each kind runs on the hosts that have it on (each timer adds up to 30 minutes of random delay, and catches up after the host was off). A host can run a kind on its own schedule: pick it on the Hosts tab.</p>
  <h3>Schedules</h3><div class="grid">${BK_MODES.map(([m,l])=>bkField("backup.schedule."+m,l,"","choice",{choices:ch,labels})).join("")}</div>
  <h3>Retention</h3><p class="who">How many snapshots each host keeps on the server for Claude, full and desktop backups (restic forget; unused data is pruned on Sundays). Home sync keeps the last 3 sets per host: its history is in the full backups.</p>
  <div class="grid">${bkField("backup.retention.daily","Daily snapshots kept","the newest one of each of the last N days","int",{min:0,max:1000})}
  ${bkField("backup.retention.weekly","Weekly snapshots kept","","int",{min:0,max:1000})}${bkField("backup.retention.monthly","Monthly snapshots kept","","int",{min:0,max:1000})}</div>`;}
function bkSizes(){
  const x=bkX()||{},hs=x.hosts||{},st=x.storage,hosts=bkHosts().filter(h=>hs[h]),dis=admin()?"":"disabled";
  const ex=new Set((bkSetting("backup.full_exclude")||[]).map(String));
  const repoRows=st?Object.entries(st.repos||{}).sort((a,b)=>b[1].bytes-a[1].bytes).map(([r,v])=>`<tr data-r><td><b>${esc(r)}</b>${r==="shared"?' <span class="who">desktop look + home sync sets</span>':""}</td><td class="n" data-v="${v.bytes}">${bytes(v.bytes)}</td><td class="n" data-v="${v.uncompressed}">${bytes(v.uncompressed)}</td><td class="n">${cnt(v.snapshots)}</td></tr>`).join("")
    +Object.entries(st.errors||{}).map(([r,e])=>`<tr data-r><td><b>${esc(r)}</b></td><td colspan="3" class="who">${esc(e)}</td></tr>`).join(""):"";
  const card=h=>{const r=hs[h]||{},u=r.usage,modes=r.modes||{};
    const top=(u&&u.top)||[],max=top.length?top[0][1]:0;
    return `<div class="card"><h2>${esc(h)} <span class="who">${u?"home "+bytes(u.home)+(u.user?" ("+esc(u.user)+")":"")+", measured "+esc(ago(u.time))+(u.partial?" (partly: the time budget ran out)":""):"sizes arrive with the agent's next poll (agent 1.2 or later)"}</span></h2>
      <div class="wrap"><table><thead><tr><th>Kind</th><th class="n">Last run</th><th class="n">Files</th><th>When</th></tr></thead><tbody>${BK_MODES.map(([m,l])=>{const s=modes[m]||{},la=s.last;
        return la||s.want?`<tr><td>${esc(l)}${s.want?"":` <span class="who">(off)</span>`}</td><td class="n">${la?bytes(la.bytes):"–"}</td><td class="n">${la?cnt(la.files):"–"}</td><td>${la?(la.ok?pill("ok","ok"):pill("failed","bad"))+" "+esc(ago(la.time)):"<span class='who'>not run yet</span>"}</td></tr>`:"";}).join("")||emptyRow(4,"nothing switched on")}</tbody></table></div>
      ${top.length?`<h3>Largest in home</h3><div class="wrap"><table class="bktop"><tbody>${top.slice(0,20).map(([n,v])=>{const dir=n.endsWith("/"),nm=n.replace(/\/$/,""),pat="/"+nm,out=ex.has(pat)||ex.has(nm);
        return `<tr><td class="mono bkname" title="${esc(n)}">${esc(n)}</td><td class="n nw">${bytes(v)}</td><td class="bkbar">${bar(max?v/max:0,2,3)}</td><td class="nw">${dir&&admin()?(out?pill("left out","mut"):`<button class="b sm" data-act="bkexcl" data-p="${esc(pat)}" ${dis} title="add ${esc(pat)} to what full backups leave out">leave out</button>`):""}</td></tr>`;}).join("")}</tbody></table></div>`:""}</div>`;};
  return `<p class="who">Sizes as the agents measure them (every 6 hours, within a time budget) and as the backup server stores them (after deduplication and compression).</p>
  <h3>On the backup server</h3>${st?`<div class="wrap"><table id="t_bkr"><thead><tr>${th("t_bkr","Repository",0)}${th("t_bkr","Stored",1,1)}${th("t_bkr","Before compression",2,1)}${th("t_bkr","Snapshots",3,1)}</tr></thead><tbody>${repoRows||emptyRow(4,"no repositories yet")}</tbody></table></div>`:`<div class="msg">Not measured yet: labxdr measures each repository hourly once the backup server answers.</div>`}
  ${hosts.length?`<div class="hosts">${hosts.map(card).join("")}</div>`:`<div class="empty">No host has reported backups yet.</div>`}`;}

// ---------- browse: a read-only explorer of every repository (restic, run by labxdr; names, sizes and dates only)
const BXI={folder:'<path d="M3 6a1 1 0 0 1 1-1h5l2 2h9a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z"/>',
  folderOpen:'<path d="M3 6a1 1 0 0 1 1-1h5l2 2h8a1 1 0 0 1 1 1v2H6l-3 9z"/><path d="M6 10h15l-3 9H3z"/>',
  file:'<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/>',chev:'<path d="M9 6l6 6-6 6"/>',snap:'<circle cx="12" cy="12" r="8"/><path d="M12 8v4l3 2"/>',
  tag:'<path d="M3 12V4h8l10 10-8 8z"/><circle cx="7.5" cy="7.5" r="1.5"/>',repo:'<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
  link:'<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>'};
const bxIco=(n,c)=>`<svg class="ico ${c||""}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${BXI[n]||""}</svg>`;
const KIND_L={full:"full home",claude:"Claude Code",desktop:"desktop look",sync:"home sync",other:"other"};
const bx=()=>{if(!S.bx)S.bx={n:{},open:{},sel:"",filter:""};return S.bx;};
const bxId=(...p)=>p.map(encodeURIComponent).join("|");
function bxNode(id){return bx().n[id];}
function bxPut(id,o){const B=bx();B.n[id]=Object.assign(B.n[id]||{},o,{id});return B.n[id];}
async function bxLoad(id){const n=bxNode(id);if(!n||n.loaded||n.loading)return;n.loading=true;n.err="";bxDraw();
  try{
    if(n.t==="root"){const r=await api("/api/backups/repos");if(r.data.available===false||!r.ok)throw new Error(r.data.error||"unavailable");
      n.kids=(r.data.repos||[]).map(x=>{const id2=bxId("r",x);bxPut(id2,{t:"repo",repo:x,name:x,parent:id});return id2;});}
    else if(n.t==="repo"){const r=await api("/api/backups/snapshots?repo="+encodeURIComponent(n.repo));if(r.data.available===false||!r.ok)throw new Error(r.data.error||"unavailable");
      const groups={};(r.data.snapshots||[]).forEach(s=>{(groups[s.kind]=groups[s.kind]||[]).push(s);});n.snaps=r.data.snapshots||[];
      n.kids=Object.keys(groups).sort().map(k=>{const gid=bxId("k",n.repo,k);
        bxPut(gid,{t:"kind",repo:n.repo,name:KIND_L[k]||k,parent:id,loaded:true,snaps:groups[k],kids:groups[k].map(s=>{const sid=bxId("s",n.repo,s.id);
          bxPut(sid,{t:"snap",repo:n.repo,snap:s.id,path:"/",name:s.time,s,parent:gid});return sid;})});return gid;});}
    else if(n.t==="snap"||n.t==="dir"){const q=new URLSearchParams({repo:n.repo,snapshot:n.snap,path:n.path});const r=await api("/api/backups/ls?"+q);
      if(r.data.available===false||!r.ok)throw new Error(r.data.error||"unavailable");n.entries=r.data.entries||[];n.truncated=r.data.truncated;
      n.kids=n.entries.map(e=>{const p=(n.path==="/"?"":n.path)+"/"+e.name,cid=bxId("d",n.repo,n.snap,p);bxPut(cid,{t:e.type==="dir"?"dir":"file",repo:n.repo,snap:n.snap,path:p,name:e.name,e,parent:id,loaded:e.type!=="dir"});return cid;});}
    n.loaded=true;
  }catch(e){n.err=e.message||"failed";}
  n.loading=false;bxDraw();}
const bxIsBox=n=>n&&["root","repo","kind","snap","dir"].includes(n.t);
function bxVisible(){const out=[],walk=(id,d)=>{const n=bxNode(id);if(!n)return;out.push([id,d]);if(bxIsBox(n)&&bx().open[id]&&n.kids)n.kids.slice(0,600).forEach(k=>walk(k,d+1));};
  (bxNode("root").kids||[]).forEach(k=>walk(k,0));return out;}
function bxRow(id,d){const n=bxNode(id),B=bx(),box=bxIsBox(n),open=!!B.open[id],sel=B.sel===id;
  const ic=n.t==="repo"?bxIco("repo","rp"):n.t==="kind"?bxIco("tag","tg"):n.t==="snap"?bxIco("snap","sn"):n.t==="dir"?bxIco(open?"folderOpen":"folder","fo"):n.e&&n.e.type==="symlink"?bxIco("link","fi"):bxIco("file","fi");
  const label=n.t==="snap"?`${esc(new Date(tsec(n.s.time)*1000).toLocaleString([], {year:"numeric",month:"short",day:"numeric",hour:"2-digit",minute:"2-digit"}))} <span class="who mono">${esc(n.s.short)}</span>`:esc(n.name);
  const meta=n.t==="file"?bytes(n.e.size):n.t==="kind"?cnt((n.snaps||[]).length):n.t==="snap"&&n.s.bytes!=null?bytes(n.s.bytes):"";
  const more=box&&open&&n.kids&&n.kids.length>600?`<div class="tr d${Math.min(d+1,20)} who">… ${cnt(n.kids.length-600)} more: see the list</div>`:"";
  return `<div class="tr d${Math.min(d,20)}${sel?" on":""}" role="treeitem" id="bx_${esc(id)}" tabindex="${sel?0:-1}" data-act="bxsel" data-id="${esc(id)}" ${box?`aria-expanded="${open}"`:""} aria-level="${d+1}">
    <span class="tw">${box?bxIco("chev"):""}</span>${ic}<span class="lb" title="${esc(n.path||n.name)}">${label}</span>${n.loading?'<span class="meta">…</span>':meta?`<span class="meta">${esc(meta)}</span>`:""}</div>${more}`;}
function bxPane(){const B=bx(),n=bxNode(B.sel);
  if(!n)return `<div class="empty">Pick a repository on the left: each host's own, and the shared one (desktop look and home sync sets). Folders open as you go; everything here is read-only.</div>`;
  if(n.err)return `<div class="msg err">${esc(n.err)}</div>`;
  const crumbs=[];let c=n;while(c&&c.t!=="root"){crumbs.unshift(c);c=bxNode(c.parent);}
  const cr=`<nav class="crumbs" aria-label="where">${crumbs.map((x,i)=>{const id=x.id;return (i?'<span class="who">›</span>':"")+`<button class="lnk" data-act="bxsel" data-id="${esc(id)}">${x.t==="snap"?esc(new Date(tsec(x.s.time)*1000).toLocaleString()):esc(x.name)}</button>`;}).join("")}</nav>`;
  if(n.loading||(!n.loaded&&bxIsBox(n)))return cr+`<div class="empty">loading…</div>`;
  if(n.t==="file"){const e=n.e||{};return cr+`<dl class="kv"><dt>Path</dt><dd class="mono">${esc(n.path)}</dd><dt>Size</dt><dd>${bytes(e.size)} <span class="who">(${cnt(e.size)} bytes)</span></dd><dt>Modified</dt><dd>${when(e.mtime)}</dd><dt>Type</dt><dd>${esc(e.type)}</dd></dl>
    <p class="who">To get this file back, restore it on the host: <span class="mono">lab-xdr backup-env ${esc(n.repo)}</span> on the controller prints the restic settings for a manual <span class="mono">restic restore ${esc((n.snap||"").slice(0,8))} --include '${esc(n.path)}'</span>.</p>`;}
  const snaps=n.t==="repo"?n.snaps:n.t==="kind"?n.snaps:null;
  if(snaps)return cr+`<div class="wrap"><table id="t_bxs"><thead><tr>${th("t_bxs","When",0)}${th("t_bxs","Kind",1)}${th("t_bxs","Host",2)}${th("t_bxs","Size",3,1)}${th("t_bxs","Files",4,1)}${th("t_bxs","Added",5,1)}</tr></thead><tbody>
    ${snaps.map(s=>`<tr data-r class="click" data-act="bxsel" data-id="${esc(bxId("s",n.repo,s.id))}" tabindex="0"><td data-v="${esc(s.time)}">${when(s.time)} <span class="who mono">${esc(s.short)}</span></td><td>${esc(KIND_L[s.kind]||s.kind)}</td><td>${esc(s.host)}</td>
      <td class="n" data-v="${s.bytes||0}">${bytes(s.bytes)}</td><td class="n" data-v="${s.files||0}">${cnt(s.files)}</td><td class="n" data-v="${s.added||0}">${bytes(s.added)}</td></tr>`).join("")||emptyRow(6,"no snapshots yet")}</tbody></table></div>`;
  const es=n.entries||[],f=(B.filter||"").toLowerCase(),shown=es.filter(e=>!f||e.name.toLowerCase().includes(f));
  const files=es.filter(e=>e.type==="file"),tot=files.reduce((a,e)=>a+(e.size||0),0);
  return cr+`<div class="tools"><input class="search" type="search" id="bxf" placeholder="Filter this folder…" value="${esc(B.filter||"")}" aria-label="filter this folder"><span class="who">${cnt(es.filter(e=>e.type==="dir").length)} folders · ${cnt(files.length)} files · ${bytes(tot)} in files here${n.truncated?" · first 5000 shown":""}</span></div>
    <div class="wrap"><table id="t_bxl"><thead><tr>${th("t_bxl","Name",0)}${th("t_bxl","Size",1,1)}${th("t_bxl","Modified",2)}</tr></thead><tbody>
    ${shown.map(e=>{const p=(n.path==="/"?"":n.path)+"/"+e.name,id=bxId("d",n.repo,n.snap,p);
      return `<tr data-r class="click" data-act="bxsel" data-id="${esc(id)}" data-open="1" tabindex="0"><td>${e.type==="dir"?bxIco("folder","fo"):bxIco(e.type==="symlink"?"link":"file","fi")} ${esc(e.name)}</td><td class="n" data-v="${e.size||0}">${e.type==="dir"?"":bytes(e.size)}</td><td data-v="${esc(e.mtime)}">${when(e.mtime)}</td></tr>`;}).join("")||emptyRow(3,f?"nothing matches":"empty folder")}</tbody></table></div>`;}
function bxDraw(){const t=$("bxt"),p=$("bxp");if(!t||!p)return;const B=bx(),r=bxNode("root");
  t.innerHTML=r.err?`<div class="msg err">${esc(r.err)}</div>`:r.loading&&!r.kids?`<div class="who">loading…</div>`:bxVisible().map(([id,d])=>bxRow(id,d)).join("");
  p.innerHTML=bxPane();applyTables();
  const s=$("bx_"+B.sel);if(s&&document.activeElement&&t.contains(document.activeElement))s.focus();}
function bkBrowse(){
  if(!admin())return `<div class="empty">Browsing backups needs the admin role.</div>`;
  if(!(bkX()||{}).browse)return `<div class="msg warn">No backup server configured for labxdr (LABXDR_BACKUP_URL / LABXDR_BACKUP_INTERNAL_URL).</div>`;
  if(!bxNode("root"))bxPut("root",{t:"root",name:"backups"});
  setTimeout(()=>{bxLoad("root");bxDraw();},0);
  return `<p class="who">Every repository on the backup server, read-only: the snapshots, their folders and files with sizes and dates. Nothing is restored or downloaded here, and every folder you open is in the audit log. Keys: ↑ ↓ move, → open, ← close, Enter select.</p>
  <div class="bx"><div class="bxt" id="bxt" role="tree" aria-label="backups"></div><div class="bxp" id="bxp"></div></div>`;}
function bxSelect(id,toggle){const B=bx(),n=bxNode(id);if(!n)return;B.sel=id;B.filter="";
  let c=bxNode(n.parent);while(c&&c.t!=="root"){B.open[c.id]=true;c=bxNode(c.parent);}
  if(bxIsBox(n)){if(toggle)B.open[id]=!B.open[id];else B.open[id]=true;if(!n.loaded)bxLoad(id);}
  bxDraw();}
document.addEventListener("keydown",ev=>{const t=$("bxt");if(!t||!t.contains(document.activeElement))return;const B=bx(),vis=bxVisible(),i=vis.findIndex(([id])=>id===B.sel),n=bxNode(B.sel);
  if(ev.key==="ArrowDown"){ev.preventDefault();if(i<vis.length-1){B.sel=vis[i+1][0];bxDraw();}}
  else if(ev.key==="ArrowUp"){ev.preventDefault();if(i>0){B.sel=vis[i-1][0];bxDraw();}}
  else if(ev.key==="ArrowRight"&&n){ev.preventDefault();if(bxIsBox(n)&&!B.open[B.sel])bxSelect(B.sel,false);else if(n.kids&&n.kids.length){B.sel=n.kids[0];bxDraw();}}
  else if(ev.key==="ArrowLeft"&&n){ev.preventDefault();if(bxIsBox(n)&&B.open[B.sel]){B.open[B.sel]=false;bxDraw();}else if(n.parent&&n.parent!=="root"){B.sel=n.parent;bxDraw();}}
  else if(ev.key==="Home"){ev.preventDefault();if(vis.length){B.sel=vis[0][0];bxDraw();}}
  else if(ev.key==="End"){ev.preventDefault();if(vis.length){B.sel=vis[vis.length-1][0];bxDraw();}}});
document.addEventListener("input",ev=>{if(ev.target&&ev.target.id==="bxf"){bx().filter=ev.target.value;const p=$("bxp"),pos=ev.target.selectionStart;p.innerHTML=bxPane();applyTables();const f=$("bxf");if(f){f.focus();try{f.setSelectionRange(pos,pos);}catch(e){}}}
  const el=ev.target;if(el&&el.dataset&&el.dataset.bkset)bkRead(el);});
document.addEventListener("change",ev=>{const el=ev.target;if(!el||!el.dataset)return;
  if(el.dataset.bkset){bkRead(el);return;}
  if(el.dataset.bkh){const w=bkWant(),h=el.dataset.bkh,v=el.value;w[h]=w[h]||{};if(v==="off")delete w[h][el.dataset.m];else w[h][el.dataset.m]=v==="on"?true:v;bkMarkDirty();
    if(el.dataset.m==="desktop"){$("main").innerHTML=backups();applyTables();const f=document.querySelector(`select[data-bkh="${CSS.escape(h)}"][data-m="desktop"]`);if(f)f.focus();}}});
function bkRead(el){const k=el.dataset.bkset,ty=el.dataset.ty;S.bkSet=S.bkSet||{};
  const v=ty==="lines"?el.value.split("\n").map(s=>s.trim()).filter(Boolean):ty==="int"?Number(el.value):el.value;
  if(JSON.stringify(v)===JSON.stringify(((S.bk||{}).setting||{})[k]))delete S.bkSet[k];else S.bkSet[k]=v;
  const f=el.closest(".field");if(f)f.classList.toggle("changed",bkHas(k));bkMarkDirty();}
function bkMarkDirty(){const n=$("bkdirty");if(n)n.classList.toggle("hide",!bkDirty());}
function audit(d){const c=d.chain||{},es=d.entries||[];
  return `<div class="kpis">${kpi("Hash chain",c.ok?"intact":"BROKEN",c.ok?"ok":"bad",c.ok?c.records+" records":"at line "+c.bad_line)}${kpi("Shown",es.length,"","newest first")}
  ${kpi("Failed or denied",es.filter(e=>!e.ok).length,es.some(e=>!e.ok)?"warn":"ok")}</div>
  <div class="card"><h2>${ico("audit")} Audit log <span class="who">everything anyone did here: sign-ins, decisions, saves, restarts, denied attempts</span></h2>
  <div class="tools">${search("t_aud","Search who, action, detail…")}</div>
  <div class="wrap tall"><table id="t_aud"><thead><tr>${th("t_aud","When",0)}${th("t_aud","Who",1)}${th("t_aud","Action",2)}${th("t_aud","Result",3)}<th>Detail</th></tr></thead><tbody>
  ${es.map(e=>{const det=Object.entries(e).filter(([k,v])=>!["ts","who","role","ip","action","ok","prev","hash"].includes(k)&&v!==null&&v!==""&&!(Array.isArray(v)&&!v.length)).map(([k,v])=>`${k}=${typeof v==="object"?JSON.stringify(v):v}`).join(" ");
    return `<tr data-r><td class="mono nw" data-v="${esc(e.ts)}">${when(e.ts)}</td><td>${esc(e.who)}</td><td class="mono">${esc(e.action)}</td><td>${e.ok?pill("ok","ok"):pill("failed","bad")}</td><td class="mono who">${esc(det)}</td></tr>`;}).join("")||emptyRow(5,"Nothing audited yet")}</tbody></table><div class="empty hide" data-none="t_aud">Nothing matches.</div></div></div>`;}
setInterval(()=>{if(S.role&&(["overview","hosts","actions","changes","host","fixes"].includes(S.tab)||(S.tab==="addclient"&&S.newcl))&&document.visibilityState==="visible"&&!busy())render();},20000);
/*CHAT_JS*/
start();
</script></body></html>
"""


HTML = chatpage.into(HTML)


def render(nonce):
    return HTML.replace("__NONCE__", nonce)
