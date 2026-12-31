"""The assistant's panel: a column beside every page of the console (over it on a small screen), kept open across pages.
page.py puts these three pieces into its one HTML document, so the same rules hold: no external asset, no inline handler
or style, every dynamic value through esc(). An answer is the model's text: it is shown through a small Markdown subset
that is escaped first, and its links may only lead to pages of this console. A card's content is written by the server
from the data; the model's part of it (the "why") is labelled as such."""

CSS = r"""
.chat{width:430px;flex:none;background:var(--surface);border-left:1px solid var(--line);display:flex;flex-direction:column;position:sticky;top:0;height:100vh;height:100dvh;min-width:0}
.chat.wide{width:min(760px,55vw)}
.chh{height:56px;flex:none;display:flex;align-items:center;gap:4px;padding:0 10px 0 16px;border-bottom:1px solid var(--line)}
.chh h2{font-size:14px;margin:0;font-weight:650;flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
button.ib{border:0;background:none;color:var(--fg2);padding:7px;border-radius:8px;cursor:pointer;line-height:0;flex:none}
button.ib:hover{background:var(--chip);color:var(--fg)}button.ib.on{background:var(--acc-bg);color:var(--acc)}
.chat button:focus-visible,.chat summary:focus-visible,#chatbtn:focus-visible{outline:2px solid var(--acc);outline-offset:1px}
.chm{flex:1;overflow-y:auto;overscroll-behavior:contain;padding:16px;display:flex;flex-direction:column;gap:14px;overflow-wrap:anywhere}
.chm>*{flex:none}
.mu{align-self:flex-end;max-width:88%;background:var(--acc-bg);border-radius:12px 12px 3px 12px;padding:8px 12px;white-space:pre-wrap}
.ma{min-width:0}.ma .tx>:first-child{margin-top:0}.ma .tx>:last-child{margin-bottom:0}
.tx p,.tx ul,.tx ol,.tx pre,.tx .wrap{margin:8px 0}.tx ul,.tx ol{padding-left:20px}.tx li{margin:3px 0}.tx h4{margin:12px 0 4px;font-size:14px}
.tx code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;background:var(--chip);border-radius:5px;padding:1px 5px}
.tx pre{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:8px 10px;overflow-x:auto}.tx pre code{background:none;padding:0}
.tx .wrap table,.tx .wrap td{font-size:12px}.tx .diff td:nth-child(n){color:inherit}.tx .diff th,.tx .diff td{padding:5px 8px 5px 0;position:static;background:none}
.mf{color:var(--mut);font-size:11px;margin-top:6px}
.stp{list-style:none;margin:0 0 8px;padding:0;font-size:12px;color:var(--fg2);display:grid;gap:4px}
.stp li{display:flex;gap:7px;align-items:baseline;min-width:0}.stp li>span:last-child{min-width:0}.stp .no{color:var(--warn)}.stp .ye{color:var(--ok)}
details.stq{margin-bottom:8px;font-size:12px;color:var(--mut)}details.stq summary{cursor:pointer;width:max-content;max-width:100%}details.stq .stp{margin:6px 0 0}
.spin{width:11px;height:11px;border-radius:50%;border:2px solid var(--line);border-top-color:var(--acc);display:inline-block;flex:none;align-self:center;animation:sp .8s linear infinite}
@keyframes sp{to{transform:rotate(360deg)}}
.cd{border:1px solid var(--line);border-radius:12px;padding:12px;margin-top:10px;background:var(--bg)}
.cd.pend{border-color:var(--acc)}.cd h3{all:unset;display:block;font-weight:650;flex:1;min-width:0}.cdh{display:flex;gap:8px;align-items:flex-start;margin-bottom:8px}
.cd dl.kv{gap:3px 12px}.cd .wrap+dl.kv{margin-top:10px}.cd .msg{margin:10px 0 0;font-size:13px}.cd .row{margin-top:10px}.cd input[type=password]{flex:1 1 110px;min-width:0}
.cd .diff{font-size:12px}.cd .diff th,.cd .diff td{padding:5px 6px;position:static}.cd .aiw{color:var(--mut);font-size:12px;margin:8px 0 0}
.cho{padding:4px 0}.cho p{color:var(--fg2);margin:0 0 12px}.sug{display:grid;gap:8px}
.sug button{text-align:left;border:1px solid var(--line);background:var(--bg);color:var(--fg);border-radius:10px;padding:9px 12px;font:inherit;font-size:13px;cursor:pointer}
.sug button:hover{border-color:var(--acc)}
.chl{list-style:none;margin:0;padding:0;display:grid;gap:6px}.chl li{display:flex;align-items:center;gap:4px}
.chl .op{flex:1;min-width:0;text-align:left;border:0;background:none;color:var(--fg);font:inherit;padding:8px 10px;border-radius:8px;cursor:pointer}.chl .op:hover,.chl .on .op{background:var(--chip)}
.chl .op b{display:block;font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.chf{flex:none;border-top:1px solid var(--line);padding:10px 12px 12px}
.cbx{display:flex;gap:6px;align-items:flex-end;border:1px solid var(--line);border-radius:12px;background:var(--bg);padding:5px}.cbx:focus-within{border-color:var(--acc)}
.cbx textarea{border:0;background:none;resize:none;min-height:34px;max-height:180px;height:34px;padding:7px 8px;flex:1;outline:0;line-height:1.4}
.cbx button.b{border-radius:9px;padding:8px}
.chn{display:flex;align-items:center;gap:8px;margin-top:8px;font-size:11px;color:var(--mut)}.chn select{padding:3px 6px;font-size:12px;border-radius:7px;flex:none}.chn span{min-width:0}
#cherr .msg{margin:0 0 8px;font-size:13px}
#chatbtn .cnt{font-size:11px;padding:0 6px;border-radius:999px;background:var(--acc-bg);color:var(--acc);font-weight:600}
@media(min-width:1200px) and (max-width:1700px){body.chaton .cols{grid-template-columns:1fr}}
@media(max-width:1199px){.chat,.chat.wide{position:fixed;right:0;top:0;z-index:12;width:min(440px,100vw);box-shadow:-12px 0 40px rgba(0,0,0,.35)}.chat.wide{width:min(760px,92vw)}}
@media(max-width:640px){.chat,.chat.wide{width:100vw;border-left:0}.chat .exp{display:none}#chatbtn span.lb{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}.cbx textarea,.cd input[type=password]{font-size:16px}}
@media(prefers-reduced-motion:reduce){.spin{animation-duration:3s}}
"""

BUTTON = '<button class="b hide" id="chatbtn" data-ch="toggle" aria-expanded="false" aria-controls="chat"></button>'

PANEL = """<section id="chat" class="chat hide" aria-label="Assistant">
<div class="chh"><h2 id="chtitle">Assistant</h2>
<button class="ib" data-ch="history" id="chhist" aria-label="Earlier conversations" title="Earlier conversations"></button><button class="ib" data-ch="new" id="chnew" aria-label="New conversation" title="New conversation"></button>
<button class="ib exp" data-ch="wide" id="chwide" aria-label="Wider or narrower" title="Wider or narrower"></button><button class="ib" data-ch="toggle" id="chclose" aria-label="Close the assistant" title="Close (Esc)"></button></div>
<div class="chm" id="chm" role="log" aria-live="polite" aria-label="Conversation" tabindex="-1"></div>
<div class="chf" id="chf"><div id="cherr" role="alert"></div>
<div class="cbx"><textarea id="chtext" rows="1" maxlength="4000" placeholder="Ask, or say what to change" aria-label="Message to the assistant"></textarea><button class="b pri" id="chsend" data-ch="send" aria-label="Send" title="Send (Enter)"></button></div>
<div class="chn"><select id="chtier" aria-label="Model"></select><span id="chnote"></span></div></div>
</section>"""

JS = r"""
// ---------- the assistant
Object.assign(P,{"chat":'<path d="M21 12a8 8 0 0 1-8 8H4l2-3a8 8 0 1 1 15-5z"/><path d="M9 11h7M9 14h4"/>',"send":'<path d="M12 19V5M6 11l6-6 6 6"/>',"halt":'<rect x="7" y="7" width="10" height="10" rx="1.5"/>',
  "close":'<path d="M6 6l12 12M18 6L6 18"/>',"clock":'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',"wide":'<path d="M9 6l-6 6 6 6M15 6l6 6-6 6"/>',"trash":'<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/>'});
const lsGet=k=>{try{return localStorage.getItem(k);}catch(e){return null;}},lsSet=(k,v)=>{try{localStorage.setItem(k,v);}catch(e){}};
let C={open:false,id:null,st:null,chat:null,hist:null,sig:"",timer:0,gen:0,sending:false,draft:{}};
$("chatbtn").innerHTML=ico("chat")+'<span class="lb">Assistant</span><span id="chcnt"></span>';
for(const [id,i] of [["chhist","clock"],["chnew","plus"],["chwide","wide"],["chclose","close"]])$(id).innerHTML=ico(i);
$("chtext").placeholder="Ask, or say what to change";
function chatInit(){                                             // after sign-in
  $("chatbtn").classList.toggle("hide",!admin());
  if(lsGet("lab-chat-wide")==="1")$("chat").classList.add("wide");
  C.id=lsGet("lab-chat-id")||null;
  if(admin()&&lsGet("lab-chat")==="1"&&innerWidth>=1200)chatOpen(false);
}
function chatReset(){clearTimeout(C.timer);C={open:false,id:null,st:null,chat:null,hist:null,sig:"",timer:0,gen:C.gen+1,sending:false,draft:{}};
  $("chat").classList.add("hide");$("chatbtn").classList.add("hide");document.body.classList.remove("chaton");$("chm").innerHTML="";$("chtext").value="";$("cherr").innerHTML="";lsSet("lab-chat-id","");}
async function chatOpen(focus){
  C.open=true;lsSet("lab-chat","1");$("chat").classList.remove("hide");document.body.classList.add("chaton");$("chatbtn").setAttribute("aria-expanded","true");
  chatDraw();if(focus)$("chtext").focus();
  await chatLoad();
}
function chatClose(){C.open=false;clearTimeout(C.timer);lsSet("lab-chat","0");$("chat").classList.add("hide");document.body.classList.remove("chaton");$("chatbtn").setAttribute("aria-expanded","false");$("chatbtn").focus();}
const chErr=t=>{$("cherr").innerHTML=t?`<div class="msg err">${esc(t)}</div>`:"";};
async function chatLoad(){
  const gen=C.gen;clearTimeout(C.timer);
  try{
    const id=C.id,r=await api(id?"/api/chat?id="+encodeURIComponent(id):"/api/chat");
    if(gen!==C.gen||C.id!==id)return;
    if(id&&r.status===404){C.id=null;C.chat=null;lsSet("lab-chat-id","");return chatLoad();}
    if(!r.ok)chErr(r.data.error||"the console did not answer");
    else{const was=C.chat&&C.chat.running;C.st=r.data;C.chat=r.data.chat||null;if(C.lost){C.lost=false;chErr("");}
      if(was&&C.chat&&!C.chat.running&&document.activeElement===document.body)$("chtext").focus();}
    chatDraw();
  }catch(e){if(gen!==C.gen||e.message==="signed out")return;C.lost=true;chErr("The console is not reachable right now. Trying again.");}
  const t=C.lost?4000:C.chat&&C.chat.running?1000:C.chat&&Object.values(C.chat.cards).some(chMoving)?5000:0;
  if(t&&C.open)C.timer=setTimeout(()=>document.visibilityState==="visible"?chatLoad():(C.timer=setTimeout(chatLoad,t)),t);
}
const chAge=c=>(Date.now()-(Date.parse(c.settled||"")||0))/1000;
const chMoving=c=>c.state==="done"&&c.action&&chAge(c)<86400&&(c.live?["awaiting","new","approved","dispatched"].includes(c.live.state)||(c.live.state==="executed"&&c.live.verify==="pending"):c.kind==="fix"&&chAge(c)<300);
// a small Markdown subset: escaped first; links only into this console
function md(src){
  const keep=[],put=h=>{keep.push(h);return "\u0001"+(keep.length-1)+"\u0001";};
  let t=String(src||"").replace(/\u0001/g,"").replace(/\r/g,"");
  t=t.replace(/```[^\n]*\n([\s\S]*?)(?:```|$)/g,(m,c)=>"\n"+put(`<pre><code>${esc(c.replace(/\n$/,""))}</code></pre>`)+"\n");
  const inl=s=>{s=s.replace(/`([^`\n]+)`/g,(m,c)=>put(`<code>${esc(c)}</code>`));
    s=s.replace(/\[([^\]\n]+)\]\(([^)\s]+)\)/g,(m,l,u)=>/^#[A-Za-z0-9/_.-]+$/.test(u)?put(`<a href="${esc(u)}">${esc(l.replace(/\*\*/g,""))}</a>`):l+" ("+u+")");
    s=esc(s).replace(/\bCVE-\d{4}-\d{4,}\b/g,m=>put(`<a href="#cve/${m}">${m}</a>`));
    return s.replace(/\*\*([^*\n]+)\*\*/g,"<b>$1</b>").replace(/(^|[\s(])\*([^*\s][^*\n]*)\*(?=[\s).,;:!?]|$)/g,"$1<i>$2</i>");};
  const out=[],ls=t.split("\n");let i=0;
  const cells=l=>l.trim().replace(/^\||\|$/g,"").split("|").map(c=>c.trim());
  while(i<ls.length){const l=ls[i];let m;
    if(!l.trim()){i++;continue;}
    if(/^\u0001\d+\u0001$/.test(l.trim())){out.push(l.trim());i++;continue;}
    if(m=l.match(/^\s*#{1,6}\s+(.*)$/)){out.push(`<h4>${inl(m[1])}</h4>`);i++;continue;}
    if(/^\s*(-{3,}|\*{3,})\s*$/.test(l)){i++;continue;}
    if(/\|/.test(l)&&i+1<ls.length&&/^[\s|:-]*-[\s|:-]*$/.test(ls[i+1])&&/\|/.test(ls[i+1])){
      const h=cells(l),rows=[];i+=2;while(i<ls.length&&/\|/.test(ls[i]))rows.push(cells(ls[i++]));
      out.push(`<div class="wrap"><table class="diff"><thead><tr>${h.map(c=>`<th>${inl(c)}</th>`).join("")}</tr></thead><tbody>${rows.map(r=>`<tr>${h.map((_,k)=>`<td>${inl(r[k]||"")}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`);continue;}
    if(m=l.match(/^\s*(?:[-*•]|(\d+)[.)])\s+/)){const ol=!!m[1],re=ol?/^\s*\d+[.)]\s+/:/^\s*[-*•]\s+/,it=[],n=m[1];
      while(i<ls.length){if(re.test(ls[i]))it.push(ls[i++].replace(re,""));else if(it.length&&/^\s{2,}\S/.test(ls[i]))it[it.length-1]+="\n"+ls[i++].trim();
        else if(ol&&!ls[i].trim()&&i+1<ls.length&&re.test(ls[i+1]))i++;else break;}
      out.push(`<${ol?`ol start="${esc(n)}"`:"ul"}>${it.map(x=>`<li>${inl(x).replace(/\n/g,"<br>")}</li>`).join("")}</${ol?"ol":"ul"}>`);continue;}
    const p=[l];i++;while(i<ls.length&&ls[i].trim()&&!/^\s*([-*•]|\d+[.)]|#{1,6})\s+/.test(ls[i])&&!/^\u0001\d+\u0001$/.test(ls[i].trim()))p.push(ls[i++]);
    out.push(`<p>${p.map(inl).join("<br>")}</p>`);}
  let h=out.join("");for(let k=0;k<3&&/\u0001/.test(h);k++)h=h.replace(/\u0001(\d+)\u0001/g,(m,n)=>keep[+n]||"");
  return h;
}
const CH_ST={pending:["your decision","acc"],running:["working","warn"],done:["done","ok"],failed:["not done","bad"],dismissed:["dismissed","mut"],expired:["too old","mut"]};
const CH_LIVE={awaiting:["needs your approval","warn"],"new":["needs your approval","warn"],expired:["the request expired","mut"],approved:["approved, waiting for the agent","acc"],dispatched:["running on the host","acc"],
  executed:["done on the host","ok"],failed:["failed on the host","bad"],rejected:["rejected","mut"],manual:["needs doing by hand","warn"]};
function chCard(c){
  const id=esc(c.id),L=c.live,pend=c.state==="pending",fix=c.kind==="fix"&&c.state==="done";let st=CH_ST[c.state]||[c.state,"mut"];
  if(c.state==="done"&&c.action){if(L)st=CH_LIVE[L.state]||[L.state,"mut"];else if(fix)st=chAge(c)<300?["the XDR is reading it","acc"]:["no longer listed","mut"];}
  const need=L&&L.decide&&fix;
  let ctl="";
  const pw=`<input type="password" id="chpw_${id}" data-chpw="${id}" placeholder="your password" autocomplete="current-password" aria-label="your password">`;
  if(pend)ctl=`<div class="row">${c.password?pw:""}<button class="b pri" data-ch="confirm" data-id="${id}">${esc(c.button)}</button><button class="b" data-ch="dismiss" data-id="${id}">No</button></div><p class="aiw">Nothing has changed yet.</p>`;
  else if(need)ctl=`<div class="row">${L.password?pw:""}<button class="b pri" data-ch="decide" data-d="approve" data-a="${esc(c.action)}" data-id="${id}">Approve and run</button><button class="b dan" data-ch="decide" data-d="reject" data-a="${esc(c.action)}" data-id="${id}">Reject</button></div>`;
  const res=c.state==="done"&&L&&L.state==="failed"?L.result||"the agent could not do it":!pend&&c.result&&!(c.state==="done"&&c.action&&L)?c.result:"";
  return `<div class="cd ${pend||need?"pend":""}" data-card="${id}"><div class="cdh"><h3 role="heading" aria-level="3">${esc(c.title)}</h3>${pill(st[0],st[1])}</div>
    ${c.diff?`<div class="wrap"><table class="diff"><thead><tr><th>Setting</th><th>Before</th><th>After</th></tr></thead><tbody>${c.diff.map(d=>`<tr><td title="${esc(d.key)}">${esc(d.label)}</td><td class="mono">${esc(chVal(d.from))}</td><td class="mono">${esc(chVal(d.to))}</td></tr>`).join("")}</tbody></table></div>`:""}
    <dl class="kv">${c.lines.map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl>
    ${c.why?`<p class="aiw">The assistant's reason: ${esc(c.why)}</p>`:""}${c.warning&&(pend||need)?`<div class="msg warn">${esc(c.warning)}</div>`:""}
    ${res?`<div class="msg ${c.state==="failed"||(L&&L.state==="failed")?"err":""}">${esc(res)}</div>`:""}${ctl}<div id="chcm_${id}" role="alert"></div></div>`;
}
const chVal=v=>v===true?"on":v===false?"off":typeof v==="string"?v:JSON.stringify(v);
const chStep=s=>`<li>${s.ok==null?'<span class="spin"></span>':s.ok?'<span class="ye">✓</span>':'<span class="no">✕</span>'}<span>${esc(s.label)}${s.about?` <span class="who">${esc(s.about)}</span>`:""}${s.note?`<br><span class="who">${esc(s.note)}</span>`:""}</span></li>`;
function chMsg(m,cards){
  if(m.role==="user")return `<div class="mu">${esc(m.text)}</div>`;
  const run=m.state==="running",st=m.steps||[],n=st.length,bad=st.filter(s=>!s.ok).length,t=((C.st||{}).tiers||[]).find(x=>x.id===m.tier);
  const steps=run?`<ul class="stp">${st.map(chStep).join("")}${n&&st[n-1].ok==null?"":'<li><span class="spin"></span><span>Thinking <span class="who" id="chsec"></span></span></li>'}</ul>`
    :n?`<details class="stq"><summary>${n} step${n>1?"s":""}${bad?`, ${bad===n&&n===1?"":bad+" "}without a result`:""}</summary><ul class="stp">${st.map(s=>chStep(s.ok==null?Object.assign({},s,{ok:false}):s)).join("")}</ul></details>`:"";
  const no=m.state==="done"&&!(m.cards||[]).length?st.filter(s=>!s.ok&&/^propose_/.test(s.tool)).pop():null;
  return `<div class="ma">${steps}${m.text?`<div class="tx">${md(m.text)}</div>`:""}${m.state==="error"?`<div class="msg err">${esc(m.error)}</div>`:m.state==="stopped"?'<div class="who">Stopped.</div>':""}
    ${no?`<div class="msg warn">Nothing was proposed or changed: ${esc(no.note)}</div>`:""}${(m.cards||[]).map(i=>cards[i]?chCard(cards[i]):"").join("")}${m.state==="done"?`<div class="mf">${esc(t?t.label:m.tier)} · ${esc(m.took||0)} s${(m.steps||[]).length?"":" · answered without looking anything up"}</div>`:""}</div>`;
}
function chIdeas(){
  const a=S.arg;
  if(S.tab==="host"&&a)return [`How is ${a} doing?`,`What should I fix first on ${a}?`,`Audit ${a} now`,`What happened on ${a} lately?`];
  if(S.tab==="cve"&&/^CVE-/i.test(a))return [`Does ${a} affect my hosts?`,`Explain ${a} simply`,"Which other CVEs matter to me now?"];
  if(S.tab==="backups")return ["Are all backups healthy?","Which hosts have no full backup?","Run the overdue backups"];
  if(S.tab==="services")return ["Is any service unhealthy, and why?","What do the labxdr logs say?","Restart Grafana"];
  if(S.tab==="settings")return ["Which settings differ from what you would choose?","Make hosts audit every hour","Ignore low-priority CVEs"];
  return ["What needs my attention?","Which fixes are safe to approve now?","Which CVEs affect my hosts?","Are the backups healthy?"];
}
function chatDraw(){
  const st=C.st||{},ch=C.chat,run=!!(ch&&ch.running)||C.sending,m=$("chm");
  $("chtitle").textContent=C.hist?"Earlier conversations":ch?ch.title:"Assistant";$("chhist").classList.toggle("on",!!C.hist);
  const pend=ch?Object.values(ch.cards).filter(c=>c.state==="pending").length:0;$("chcnt").className=pend&&!C.open?"cnt":"";$("chcnt").textContent=pend&&!C.open?pend:"";
  $("chf").classList.toggle("hide",!!C.hist);
  const sel=$("chtier"),ts=st.tiers||[],opt=ts.map(t=>`<option value="${esc(t.id)}">${esc(t.label)}</option>`).join("");
  if(sel.dataset.sig!==opt){sel.dataset.sig=opt;sel.innerHTML=opt;const w=lsGet("lab-chat-tier");sel.value=ts.some(t=>t.id===w)?w:st["default"]||"";}
  const t=ts.find(x=>x.id===sel.value);sel.classList.toggle("hide",!ts.length||!st.ready);
  $("chnote").textContent=!t||!st.ready?"":t.lan?"Runs on your own hardware; nothing leaves the LAN.":`Leaves your LAN (home paths and addresses masked). ${t.used} of ${t.cap} calls used today.`;
  const b=$("chsend"),stop=!!(ch&&ch.running);if(b.dataset.m!==String(stop)){b.dataset.m=String(stop);b.innerHTML=ico(stop?"halt":"send");b.dataset.ch=stop?"stop":"send";b.setAttribute("aria-label",stop?"Stop":"Send");b.title=stop?"Stop":"Send (Enter)";}
  b.disabled=C.sending||(!stop&&!st.ready);$("chtext").disabled=!!C.st&&!st.ready;
  let h;
  if(C.hist)h=C.hist.length?`<ul class="chl">${C.hist.map(c=>`<li class="${c.id===C.id?"on":""}"><button class="op" data-ch="open" data-id="${esc(c.id)}"><b>${esc(c.title)}</b><span class="who">${esc(ago(c.updated))}${c.running?" · answering":""}${c.pending?` · ${c.pending} to decide`:""}</span></button><button class="ib" data-ch="delete" data-id="${esc(c.id)}" aria-label="Delete ${esc(c.title)}" title="Delete">${ico("trash")}</button></li>`).join("")}</ul>`:'<div class="empty">No conversations yet.</div>';
  else if(!C.st)h='<div class="who"><span class="spin"></span> Loading</div>';
  else if(ch)h=ch.msgs.map(x=>chMsg(x,ch.cards)).join("");
  else h=`<div class="cho">${st.ready?`<p>Ask about hosts, findings, CVEs, fixes, backups, services or settings, or say what to change. A change first appears here as a card, and only your click makes it happen.</p><div class="sug">${chIdeas().map(x=>`<button data-ch="idea">${esc(x)}</button>`).join("")}</div>`:`<div class="msg warn">${esc(st.why)}</div>`}</div>`;
  if(h!==C.sig){                                                  // redraw only on a change: a password being typed, a selection and the scroll stay
    const vals={},act=document.activeElement,fid=act&&m.contains(act)?act.id:"",end=m.scrollHeight-m.scrollTop-m.clientHeight<60,opened=[...m.querySelectorAll("details")].map(d=>d.open);
    m.querySelectorAll("input[data-chpw]").forEach(i=>{vals[i.id]=i.value;});const says={};m.querySelectorAll('[id^="chcm_"]').forEach(e=>{if(e.innerHTML)says[e.id]=e.innerHTML;});
    const top=m.scrollTop;C.sig=h;m.innerHTML=h;
    for(const k in vals){const e=$(k);if(e)e.value=vals[k];}for(const k in says){const e=$(k);if(e)e.innerHTML=says[k];}
    m.querySelectorAll("details").forEach((d,i)=>{if(opened[i])d.open=true;});
    if(fid&&$(fid))$(fid).focus({preventScroll:true});
    m.scrollTop=C.hist||!ch?0:end||C.jump?m.scrollHeight:top;C.jump=false;
  }
  const s=$("chsec");if(s)s.textContent=ch&&ch.elapsed>2?ch.elapsed+" s":"";
}
function chGrow(){const t=$("chtext");t.style.height="34px";t.style.height=Math.min(180,t.scrollHeight)+"px";}
async function chatSend(text){
  text=(text||"").trim();if(!text||C.sending||(C.chat&&C.chat.running))return;
  C.sending=true;chErr("");chatDraw();const gen=C.gen;
  try{
    const page=S.tab+(S.arg?"/"+encodeURIComponent(S.arg):S.tab==="security"?"/"+S.sec:"");
    const r=await api("/api/chat/send",{body:{chat:C.id,text,tier:$("chtier").value,context:page}});
    if(gen!==C.gen)return;
    if(!r.ok)chErr(r.data.error||"not sent");
    else{C.id=r.data.chat;lsSet("lab-chat-id",C.id);if($("chtext").value.trim()===text){$("chtext").value="";chGrow();}C.jump=true;}
  }catch(e){if(gen===C.gen&&e.message!=="signed out")chErr("Not sent: the console is not reachable.");}
  C.sending=false;if(gen===C.gen)await chatLoad();
}
async function chDo(b,path,body,done){                              // a click on a card
  const id=b.dataset.id,pw=$("chpw_"+id),say=(t,c)=>{const e=$("chcm_"+id);if(e)e.innerHTML=t?`<div class="msg ${c}">${esc(t)}</div>`:"";};
  if(pw&&!pw.value&&b.dataset.d!=="dismiss"){say("Enter your password first.","err");pw.focus();return;}
  const row=b.closest(".row"),bs=[...row.querySelectorAll("button")];bs.forEach(x=>{x.disabled=true;});say("","");
  try{const r=await api(path,{body:Object.assign(body,pw?{password:pw.value}:{})});const p=$("chpw_"+id);if(p)p.value="";
    if(!r.ok)say(r.data.error||r.data.detail||"that did not work",r.status===400&&/reload|already|too old/.test(r.data.error||"")?"":"err");
    if(!r.ok&&r.data.password&&p)p.focus();
    if(r.ok&&done)done();
  }catch(e){if(e.message!=="signed out")say("The console is not reachable: check whether it happened before you click again.","err");}
  bs.forEach(x=>{x.disabled=false;});await chatLoad();
}
const chRefresh=()=>setTimeout(()=>{if(S.role&&!busy()&&!["settings","backups"].includes(S.tab))render();},1200);
document.addEventListener("click",async ev=>{
  const l=ev.target.closest("#chat a[href^='#']");if(l){if(innerWidth<1200)chatClose();return;}
  const b=ev.target.closest("[data-ch]");if(!b||b.disabled)return;const a=b.dataset.ch,id=b.dataset.id;
  if(a==="toggle")return C.open?chatClose():chatOpen(true);
  if(a==="wide"){const w=$("chat").classList.toggle("wide");lsSet("lab-chat-wide",w?"1":"0");return;}
  if(a==="send")return chatSend($("chtext").value);
  if(a==="idea")return chatSend(b.textContent);
  if(a==="stop"){b.disabled=true;await api("/api/chat/stop",{body:{chat:C.id}});return chatLoad();}
  if(a==="new"){C.gen++;clearTimeout(C.timer);C.sending=false;C.id=null;C.chat=null;C.hist=null;lsSet("lab-chat-id","");chErr("");chatDraw();$("chtext").focus();return chatLoad();}
  if(a==="history"){if(C.hist){C.hist=null;chatDraw();return;}const r=await api("/api/chat");C.hist=r.data.chats||[];chatDraw();return;}
  if(a==="open"){C.gen++;C.sending=false;C.id=id;C.chat=null;C.hist=null;C.jump=true;lsSet("lab-chat-id",id);chErr("");chatDraw();return chatLoad();}
  if(a==="delete"){const c=(C.hist||[]).find(x=>x.id===id);if(!confirm(`Delete "${c?c.title:"this conversation"}"?`))return;const r=await api("/api/chat/delete",{body:{chat:id}});if(!r.ok){alert(r.data.error||"not deleted");return;}
    if(C.id===id){C.gen++;C.id=null;C.chat=null;lsSet("lab-chat-id","");}const l2=await api("/api/chat");if(C.hist)C.hist=l2.data.chats||[];chatDraw();return;}
  const card=((C.chat||{}).cards||{})[id];if(!card)return;
  if(a==="dismiss"){b.dataset.d="dismiss";return chDo(b,"/api/chat/dismiss",{chat:C.id,card:id});}
  if(a==="confirm")return chDo(b,"/api/chat/confirm",{chat:C.id,card:id,digest:card.digest},chRefresh);
  if(a==="decide")return chDo(b,"/api/xdr/decide",{id:b.dataset.a,decision:b.dataset.d},chRefresh);
});
$("chtext").addEventListener("input",chGrow);
$("chtier").addEventListener("change",()=>{lsSet("lab-chat-tier",$("chtier").value);chatDraw();});
$("chat").addEventListener("keydown",ev=>{
  if(ev.key==="Escape"){ev.preventDefault();if(C.hist){C.hist=null;chatDraw();}else chatClose();return;}
  if(ev.key!=="Enter"||ev.isComposing)return;
  if(ev.target.id==="chtext"&&!ev.shiftKey){ev.preventDefault();chatSend(ev.target.value);}
  else if(ev.target.dataset&&ev.target.dataset.chpw){ev.preventDefault();const p=ev.target.closest(".row").querySelector(".b.pri");if(p)p.click();}
});
window.addEventListener("hashchange",()=>{if(C.open&&!C.chat)chatDraw();});
"""


def into(html):
    """The console's page with the panel in it."""
    for mark, piece in (("/*CHAT_CSS*/", CSS), ("<!--CHAT_BUTTON-->", BUTTON), ("<!--CHAT_PANEL-->", PANEL), ("/*CHAT_JS*/", JS)):
        if html.count(mark) != 1:
            raise ValueError(f"page.py needs exactly one {mark}")
        html = html.replace(mark, piece)
    return html
