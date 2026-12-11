"""Self-contained HTML report: Dashboard, Checks run, Compliance, Findings.

No external assets (works offline / air-gapped). Data is embedded as JSON and
rendered with vanilla JS. Status colors follow a fixed status palette and are
always paired with an icon + label (never color alone).
"""

import json
from collections import Counter, defaultdict

STATUS_ORDER = ["FAIL", "ERROR", "MANUAL", "PASS", "MUTED", "NOT_APPLICABLE", "NO_RESOURCES"]


def check_overall_status(counts: Counter) -> str:
    if counts.get("FAIL"):
        return "FAIL"
    if counts.get("ERROR"):
        return "ERROR"
    if counts.get("PASS"):
        return "PASS"
    if counts.get("MANUAL"):
        return "MANUAL"
    if counts.get("MUTED"):
        return "MUTED"
    return "NO_RESOURCES"


def build_report_data(findings, checks, runs, context, compliance):
    """compliance: list of (framework, summary) tuples."""
    by_check = defaultdict(Counter)
    for f in findings:
        by_check[f.check_id]["MUTED" if f.muted else f.status] += 1
    durations = defaultdict(float)
    for r in runs:
        durations[r.check_id] += r.duration
    fw_by_check = defaultdict(list)
    for fw, summary in compliance:
        for req in summary:
            for cid in req["checks"]:
                fw_by_check[cid].append(f"{fw.key}:{req['id']}")

    check_rows = []
    for ch in checks:
        m = ch.metadata
        counts = by_check.get(ch.check_id, Counter())
        rem = m.get("Remediation", {})
        check_rows.append(
            {
                "id": ch.check_id,
                "title": ch.title,
                "service": ch.service,
                "severity": ch.severity,
                "scope": ch.scope,
                "status": check_overall_status(counts),
                "counts": dict(counts),
                "duration": round(durations.get(ch.check_id, 0.0), 1),
                "description": m.get("Description", ""),
                "risk": m.get("Risk", ""),
                "remediation": rem.get("Recommendation", {}).get("Text", ""),
                "remediation_cli": rem.get("Code", {}).get("CLI", ""),
                "categories": m.get("Categories", []),
                "requirements": fw_by_check.get(ch.check_id, []),
            }
        )

    frameworks = []
    for fw, summary in compliance:
        frameworks.append(
            {
                "key": fw.key,
                "name": fw.name,
                "version": fw.version,
                "description": fw.description,
                "group_by": fw.group_by,
                "requirements": [
                    {k: r[k] for k in ("id", "name", "description", "group", "checks", "status", "findings")}
                    for r in summary
                ],
            }
        )

    return {
        "context": context,
        "checks": check_rows,
        "findings": [
            {
                "check_id": f.check_id,
                "service": f.service,
                "severity": f.severity,
                "status": "MUTED" if f.muted else f.status,
                "subscription": f.subscription_name,
                "subscription_id": f.subscription_id,
                "resource_group": f.resource_group,
                "resource_name": f.resource_name,
                "resource_id": f.resource_id,
                "location": f.location,
                "message": f.status_extended,
            }
            for f in findings
        ],
        "frameworks": frameworks,
    }


def write_dashboard(data: dict, path: str):
    payload = json.dumps(data, separators=(",", ":")).replace("</", "<\\/")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(TEMPLATE.replace("/*__DATA__*/null", payload))


TEMPLATE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>azcli-checks report</title>
<style>
:root{color-scheme:light;
 --surface-0:#f6f7f9;--surface-1:#ffffff;--surface-2:#eef0f3;--border:#dfe2e7;
 --text-primary:#191919;--text-secondary:#5f6368;--accent:#1757ac;
 --good:#0aac23;--good-text:#006c10;--warning:#fbb315;--serious:#f18a59;--critical:#dc3c3d;
 --neutral:#9aa0a6;--series-1:#257de0;--track:#eceef1}
:root[data-theme="dark"]{color-scheme:dark;
 --surface-0:#111111;--surface-1:#191919;--surface-2:#232323;--border:#333333;
 --text-primary:#efefef;--text-secondary:#9c9c9c;--accent:#84b9f3;
 --good-text:#3fd35a;--neutral:#6f6f6f;--series-1:#338ced;--track:#2a2a2a}
@media (prefers-color-scheme:dark){:root:where(:not([data-theme="light"])){color-scheme:dark;
 --surface-0:#111111;--surface-1:#191919;--surface-2:#232323;--border:#333333;
 --text-primary:#efefef;--text-secondary:#9c9c9c;--accent:#84b9f3;
 --good-text:#3fd35a;--neutral:#6f6f6f;--series-1:#338ced;--track:#2a2a2a}}
*{box-sizing:border-box}
body{margin:0;font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif;background:var(--surface-0);color:var(--text-primary)}
header{background:var(--surface-1);border-bottom:1px solid var(--border);padding:16px 24px;display:flex;gap:16px;align-items:center;flex-wrap:wrap}
header h1{font-size:18px;margin:0 16px 0 0}
.ctx{color:var(--text-secondary);font-size:12px;display:flex;gap:14px;flex-wrap:wrap}
.ctx b{color:var(--text-primary);font-weight:600}
nav{display:flex;gap:4px;padding:0 24px;background:var(--surface-1);border-bottom:1px solid var(--border);position:sticky;top:0;z-index:5}
nav button{background:none;border:0;border-bottom:2px solid transparent;padding:10px 14px;color:var(--text-secondary);font:inherit;cursor:pointer}
nav button[aria-selected="true"]{color:var(--text-primary);border-color:var(--accent);font-weight:600}
nav .spacer{flex:1}
main{padding:20px 24px;max-width:1500px;margin:0 auto}
section[hidden]{display:none}
.grid{display:grid;gap:16px}
.tiles{grid-template-columns:repeat(auto-fit,minmax(160px,1fr))}
.two{grid-template-columns:repeat(auto-fit,minmax(420px,1fr))}
.card{background:var(--surface-1);border:1px solid var(--border);border-radius:8px;padding:16px}
.card h2{font-size:14px;margin:0 0 12px;font-weight:600}
.card .sub{color:var(--text-secondary);font-size:12px;margin:-8px 0 12px}
.tile .v{font-size:28px;font-weight:650;font-variant-numeric:tabular-nums}
.tile .l{color:var(--text-secondary);font-size:12px}
.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:12px;color:var(--text-secondary);margin-bottom:10px}
.legend span{display:inline-flex;align-items:center;gap:6px}
.sw{width:10px;height:10px;border-radius:2px;display:inline-block}
.stack{display:flex;gap:2px;height:14px;border-radius:4px;overflow:hidden;background:var(--track)}
.stack.big{height:22px}
.stack i{display:block;height:100%;min-width:2px}
.brow{display:grid;grid-template-columns:minmax(120px,220px) 1fr 70px;gap:10px;align-items:center;padding:3px 0;cursor:default}
.brow .n{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-size:12px}
.brow .t{font-size:12px;color:var(--text-secondary);text-align:right;font-variant-numeric:tabular-nums}
.brow.click{cursor:pointer}.brow.click:hover .n{text-decoration:underline}
.bar{height:12px;background:var(--track);border-radius:4px;overflow:hidden}
.bar i{display:block;height:100%;border-radius:0 4px 4px 0;background:var(--series-1)}
.badge{display:inline-flex;align-items:center;gap:4px;padding:1px 7px;border-radius:10px;font-size:11px;font-weight:600;white-space:nowrap;border:1px solid}
.st-PASS{color:var(--good-text);border-color:var(--good)}
.st-FAIL{color:var(--critical);border-color:var(--critical)}
.st-MANUAL{color:var(--text-primary);border-color:var(--warning)}
.st-ERROR{color:var(--text-primary);border-color:var(--serious)}
.st-MUTED,.st-NOT_APPLICABLE,.st-NO_RESOURCES{color:var(--text-secondary);border-color:var(--neutral)}
.sev{font-size:11px;text-transform:uppercase;letter-spacing:.03em;color:var(--text-secondary)}
.sev-critical,.sev-high{color:var(--text-primary);font-weight:650}
.filters{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;align-items:center}
.filters input,.filters select{background:var(--surface-1);color:var(--text-primary);border:1px solid var(--border);border-radius:6px;padding:6px 8px;font:inherit;font-size:13px}
.filters input[type=search]{min-width:260px}
.filters .count{color:var(--text-secondary);font-size:12px;margin-left:auto}
table{width:100%;border-collapse:collapse;font-size:13px;background:var(--surface-1)}
th,td{padding:7px 8px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top}
th{position:sticky;top:41px;background:var(--surface-2);font-weight:600;font-size:12px;cursor:pointer;user-select:none;z-index:1}
td code{font-size:12px}
tr.detail td{background:var(--surface-2)}
.muted{color:var(--text-secondary)}
.small{font-size:12px}
.pre{white-space:pre-wrap}
.fw-head{display:flex;justify-content:space-between;align-items:baseline;gap:12px;flex-wrap:wrap}
.score{font-size:32px;font-weight:650}
#tip{position:fixed;pointer-events:none;background:var(--surface-1);color:var(--text-primary);border:1px solid var(--border);box-shadow:0 4px 14px rgba(0,0,0,.18);border-radius:6px;padding:8px 10px;font-size:12px;z-index:50;display:none;max-width:320px}
button.link{background:none;border:0;color:var(--accent);cursor:pointer;font:inherit;padding:0}
.themebtn{background:var(--surface-2);border:1px solid var(--border);color:var(--text-primary);border-radius:6px;padding:4px 10px;cursor:pointer;font:inherit;font-size:12px;margin:6px 0}
@media print{nav,.filters,.themebtn{display:none}section[hidden]{display:block}th{position:static}}
</style></head>
<body>
<header><h1>azcli-checks report</h1><div class="ctx" id="ctx"></div></header>
<nav role="tablist">
 <button role="tab" data-tab="dash" aria-selected="true">Dashboard</button>
 <button role="tab" data-tab="checks">Checks run</button>
 <button role="tab" data-tab="compliance">Compliance</button>
 <button role="tab" data-tab="findings">Findings</button>
 <span class="spacer"></span>
 <button class="themebtn" id="theme" title="Toggle light/dark">Theme</button>
</nav>
<main>
<section id="dash"></section>
<section id="checks" hidden></section>
<section id="compliance" hidden></section>
<section id="findings" hidden></section>
</main>
<div id="tip" role="tooltip"></div>
<script>
const DATA = /*__DATA__*/null;
const ST = {
  PASS:{label:'Pass',icon:'✓',color:'var(--good)'},
  FAIL:{label:'Fail',icon:'✗',color:'var(--critical)'},
  ERROR:{label:'Error',icon:'⚠',color:'var(--serious)'},
  MANUAL:{label:'Manual',icon:'✎',color:'var(--warning)'},
  MUTED:{label:'Muted',icon:'⊘',color:'var(--neutral)'},
  NOT_APPLICABLE:{label:'Not applicable',icon:'–',color:'var(--neutral)'},
  NO_RESOURCES:{label:'No resources',icon:'–',color:'var(--neutral)'}
};
const STACK = ['PASS','FAIL','ERROR','MANUAL','MUTED'];
const SEVS = ['critical','high','medium','low','informational'];
const esc = s => String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const badge = s => `<span class="badge st-${s}">${ST[s]?ST[s].icon:''} ${esc(ST[s]?ST[s].label:s)}</span>`;
const sev = s => `<span class="sev sev-${esc(s)}">${esc(s)}</span>`;
const count = (arr,key) => arr.reduce((m,x)=>{const k=typeof key==='function'?key(x):x[key];m[k]=(m[k]||0)+1;return m},{});
const pct = (a,b) => b ? Math.round(a*1000/b)/10 : 0;

// ---------- tooltip ----------
const tip = document.getElementById('tip');
document.addEventListener('mousemove', e => {
  const t = e.target.closest('[data-tip]');
  if (!t) { tip.style.display='none'; return; }
  tip.innerHTML = t.getAttribute('data-tip'); tip.style.display='block';
  const w = tip.offsetWidth, h = tip.offsetHeight;
  tip.style.left = Math.min(e.clientX+14, innerWidth-w-8)+'px';
  tip.style.top = (e.clientY+h+20>innerHeight ? e.clientY-h-10 : e.clientY+14)+'px';
});

// ---------- theme ----------
document.getElementById('theme').onclick = () => {
  const r = document.documentElement, dark = r.dataset.theme ? r.dataset.theme==='dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  r.dataset.theme = dark ? 'light' : 'dark';
};

// ---------- tabs ----------
function show(tab){
  document.querySelectorAll('nav [role=tab]').forEach(b=>b.setAttribute('aria-selected', b.dataset.tab===tab));
  document.querySelectorAll('main > section').forEach(s=>s.hidden = s.id!==tab);
  history.replaceState(null,'','#'+tab);
}
document.querySelectorAll('nav [role=tab]').forEach(b=>b.onclick=()=>show(b.dataset.tab));

// ---------- building blocks ----------
function legend(keys, counts){ return `<div class="legend">${keys.map(k=>`<span><i class="sw" style="background:${ST[k].color}"></i>${ST[k].icon} ${ST[k].label}${counts?` <b>${counts[k]||0}</b>`:''}</span>`).join('')}</div>`; }
function stack(counts, label, big){
  const total = STACK.reduce((a,k)=>a+(counts[k]||0),0);
  if(!total) return `<div class="stack${big?' big':''}"></div>`;
  return `<div class="stack${big?' big':''}">${STACK.filter(k=>counts[k]).map(k=>
    `<i style="width:${counts[k]*100/total}%;background:${ST[k].color}" data-tip="<b>${esc(label)}</b><br>${ST[k].icon} ${ST[k].label}: ${counts[k]} (${pct(counts[k],total)}%)"></i>`).join('')}</div>`;
}
function stackRows(groups, opts={}){
  // groups: [{name, counts, onclick}] - sorted by fails desc
  return groups.map(g=>{
    const total = STACK.reduce((a,k)=>a+(g.counts[k]||0),0);
    return `<div class="brow${g.click?' click':''}" ${g.click?`data-go="${esc(g.click)}"`:''}>
      <span class="n" title="${esc(g.name)}">${esc(g.name)}</span>${stack(g.counts,g.name)}
      <span class="t">${g.counts.FAIL||0} / ${total}</span></div>`}).join('');
}
function tile(v,l,tipText){ return `<div class="card tile" ${tipText?`data-tip="${esc(tipText)}"`:''}><div class="v">${v}</div><div class="l">${l}</div></div>`; }

// ---------- context ----------
document.getElementById('ctx').innerHTML = Object.entries(DATA.context).map(([k,v])=>`<span>${esc(k)}: <b>${esc(v)}</b></span>`).join('');

// ---------- dashboard ----------
function renderDash(){
  const F = DATA.findings, C = DATA.checks;
  const fc = count(F,'status'), cc = count(C,'status');
  const evaluated = (fc.PASS||0)+(fc.FAIL||0);
  const highFails = F.filter(f=>f.status==='FAIL'&&(f.severity==='critical'||f.severity==='high')).length;
  let h = `<div class="grid tiles">
    ${tile(C.length,'Checks run')}
    ${tile(F.length,'Findings')}
    ${tile(pct(fc.PASS||0,evaluated)+'%','Pass rate','PASS / (PASS + FAIL) findings')}
    ${tile(fc.FAIL||0,'Failed findings')}
    ${tile(highFails,'Critical + high failures')}
    ${tile(cc.FAIL||0,'Failing checks', 'Checks with at least one FAIL')}
    ${tile(cc.ERROR||0,'Checks with errors','Could not complete (permissions, API errors)')}
  </div><div style="height:16px"></div>`;

  h += `<div class="card"><h2>Findings by status</h2>${legend(STACK.filter(k=>fc[k]), fc)}${stack(fc,'All findings',true)}</div><div style="height:16px"></div>`;

  // compliance scores
  if (DATA.frameworks.length){
    h += `<div class="grid two">` + DATA.frameworks.map(fw=>{
      const rc = count(fw.requirements,'status');
      const score = pct(rc.PASS||0,(rc.PASS||0)+(rc.FAIL||0));
      return `<div class="card"><div class="fw-head"><h2>${esc(fw.name)}</h2><span class="score" data-tip="Requirements PASS / (PASS + FAIL)">${score}%</span></div>
        <div class="sub">${fw.requirements.length} requirements &middot; ${Object.keys(ST).filter(k=>rc[k]).map(k=>`${ST[k].icon} ${ST[k].label} ${rc[k]}`).join(' &middot; ')}</div>
        ${groupScores(fw)}</div>`}).join('') + `</div><div style="height:16px"></div>`;
  }

  const bySev = SEVS.map(s=>({name:s, counts:count(F.filter(f=>f.severity===s),'status')})).filter(g=>Object.keys(g.counts).length);
  const bySvc = Object.entries(groupBy(F,'service')).map(([k,v])=>({name:k,counts:count(v,'status'),click:'svc:'+k})).sort((a,b)=>(b.counts.FAIL||0)-(a.counts.FAIL||0)||a.name.localeCompare(b.name));
  const bySub = Object.entries(groupBy(F,'subscription')).map(([k,v])=>({name:k,counts:count(v,'status'),click:'sub:'+k})).sort((a,b)=>(b.counts.FAIL||0)-(a.counts.FAIL||0));
  const byRg = Object.entries(groupBy(F.filter(f=>f.resource_group),'resource_group')).map(([k,v])=>({name:k,counts:count(v,'status'),click:'rg:'+k})).sort((a,b)=>(b.counts.FAIL||0)-(a.counts.FAIL||0)).slice(0,15);
  const topChecks = C.filter(c=>c.counts.FAIL).sort((a,b)=>SEVS.indexOf(a.severity)-SEVS.indexOf(b.severity)||b.counts.FAIL-a.counts.FAIL).slice(0,15);

  h += `<div class="grid two">
   <div class="card"><h2>Findings by severity</h2><div class="sub">failed / total</div>${legend(STACK.filter(k=>fc[k]))}${stackRows(bySev)}</div>
   <div class="card"><h2>Findings by subscription</h2><div class="sub">failed / total &middot; click to filter findings</div>${legend(STACK.filter(k=>fc[k]))}${stackRows(bySub)}</div>
   <div class="card"><h2>Findings by service</h2><div class="sub">failed / total &middot; click to filter findings</div>${legend(STACK.filter(k=>fc[k]))}${stackRows(bySvc)}</div>
   <div class="card"><h2>Top resource groups by failures</h2><div class="sub">failed / total &middot; top 15</div>${legend(STACK.filter(k=>fc[k]))}${byRg.length?stackRows(byRg):'<p class="muted">No resource-group scoped findings.</p>'}</div>
  </div><div style="height:16px"></div>
  <div class="card"><h2>Top failing checks</h2><div class="sub">ordered by severity, then failed resources</div>
   <table><thead><tr><th>Severity</th><th>Check</th><th>Service</th><th>Failed</th><th>Total</th></tr></thead><tbody>
   ${topChecks.map(c=>`<tr><td>${sev(c.severity)}</td><td><button class="link" data-go="chk:${esc(c.id)}">${esc(c.title)}</button><br><code class="muted">${esc(c.id)}</code></td><td>${esc(c.service)}</td><td>${c.counts.FAIL}</td><td>${Object.values(c.counts).reduce((a,b)=>a+b,0)}</td></tr>`).join('') || '<tr><td colspan=5 class="muted">No failing checks.</td></tr>'}
   </tbody></table></div>`;
  document.getElementById('dash').innerHTML = h;
}
function groupBy(arr,key){ return arr.reduce((m,x)=>{(m[x[key]]=m[x[key]]||[]).push(x);return m},{}); }
function groupScores(fw){
  const g = groupBy(fw.requirements,'group');
  return Object.entries(g).map(([name,reqs])=>{
    const c = count(reqs,'status'), p = (c.PASS||0), f = (c.FAIL||0), s = pct(p,p+f), auto = p+f;
    return `<div class="brow" data-tip="<b>${esc(name)}</b><br>${Object.keys(ST).filter(k=>c[k]).map(k=>ST[k].icon+' '+ST[k].label+': '+c[k]).join('<br>')}">
      <span class="n">${esc(name||'(ungrouped)')}</span><div class="bar">${auto?`<i style="width:${s}%"></i>`:''}</div><span class="t">${auto?s+'%':'manual'}</span></div>`}).join('');
}

// ---------- tables (sortable, filterable) ----------
function sortable(table){
  table.querySelectorAll('th').forEach((th,i)=>th.onclick=()=>{
    const tb = table.tBodies[0], rows=[...tb.rows].filter(r=>!r.classList.contains('detail'));
    const dir = th.dataset.dir==='asc'?'desc':'asc'; th.dataset.dir=dir;
    rows.sort((a,b)=>{const x=a.cells[i].dataset.v||a.cells[i].textContent, y=b.cells[i].dataset.v||b.cells[i].textContent;
      const nx=parseFloat(x), ny=parseFloat(y); const r=(!isNaN(nx)&&!isNaN(ny))?nx-ny:x.localeCompare(y); return dir==='asc'?r:-r});
    rows.forEach(r=>{tb.appendChild(r); const d=r.nextDetail; if(d) tb.appendChild(d);});
  });
}
function options(vals){ return ['<option value="">all</option>',...[...new Set(vals)].sort().map(v=>`<option>${esc(v)}</option>`)].join(''); }

function renderChecks(){
  const C = DATA.checks;
  const el = document.getElementById('checks');
  el.innerHTML = `<div class="filters">
    <input type="search" id="cq" placeholder="Search checks...">
    <select id="cs"><option value="">all statuses</option>${Object.keys(ST).filter(k=>C.some(c=>c.status===k)).map(k=>`<option value="${k}">${ST[k].label}</option>`).join('')}</select>
    <select id="cv">${options(C.map(c=>c.service)).replace('>all<','>all services<')}</select>
    <select id="ce"><option value="">all severities</option>${SEVS.map(s=>`<option>${s}</option>`).join('')}</select>
    <span class="count" id="cn"></span></div>
    <table id="ct"><thead><tr><th>Status</th><th>Severity</th><th>Service</th><th>Check</th><th>Pass</th><th>Fail</th><th>Other</th><th>Time (s)</th><th>Compliance</th></tr></thead><tbody>
    ${C.map(c=>{const o=(c.counts.MANUAL||0)+(c.counts.ERROR||0)+(c.counts.MUTED||0);
      return `<tr data-id="${esc(c.id)}" data-status="${c.status}" data-service="${esc(c.service)}" data-severity="${c.severity}">
      <td data-v="${STATUS_ORDER(c.status)}">${badge(c.status)}</td><td data-v="${SEVS.indexOf(c.severity)}">${sev(c.severity)}</td><td>${esc(c.service)}</td>
      <td><button class="link" data-toggle>${esc(c.title)}</button><br><code class="muted">${esc(c.id)}</code>${c.scope==='tenant'?' <span class="muted small">(tenant)</span>':''}</td>
      <td>${c.counts.PASS||0}</td><td>${c.counts.FAIL||0}</td><td>${o}</td><td>${c.duration}</td>
      <td class="small">${c.requirements.length?esc(c.requirements.slice(0,4).join(', '))+(c.requirements.length>4?` +${c.requirements.length-4}`:''):'<span class="muted">-</span>'}</td></tr>`}).join('')}
    </tbody></table>`;
  const t = el.querySelector('#ct'); sortable(t);
  t.addEventListener('click', e=>{
    const b = e.target.closest('[data-toggle]'); if(!b) return;
    const tr = b.closest('tr'); if (tr.nextDetail){ tr.nextDetail.remove(); tr.nextDetail=null; return; }
    const c = C.find(x=>x.id===tr.dataset.id); const d = document.createElement('tr'); d.className='detail';
    d.innerHTML = `<td colspan="9"><div class="grid two">
      <div><b>Description</b><p class="pre">${esc(c.description)}</p><b>Risk</b><p class="pre">${esc(c.risk)}</p></div>
      <div><b>Remediation</b><p class="pre">${esc(c.remediation)}</p>${c.remediation_cli?`<b>CLI</b><pre class="pre small">${esc(c.remediation_cli)}</pre>`:''}
      ${c.requirements.length?`<b>Compliance requirements</b><p class="small">${esc(c.requirements.join(', '))}</p>`:''}
      <button class="link" data-go="chk:${esc(c.id)}">View ${Object.values(c.counts).reduce((a,b)=>a+b,0)} findings &rarr;</button></div></div></td>`;
    tr.after(d); tr.nextDetail = d;
  });
  const apply = ()=>{ const q=el.querySelector('#cq').value.toLowerCase(), s=el.querySelector('#cs').value, v=el.querySelector('#cv').value, sv=el.querySelector('#ce').value; let n=0;
    t.querySelectorAll('tbody tr:not(.detail)').forEach(r=>{const ok=(!q||r.textContent.toLowerCase().includes(q))&&(!s||r.dataset.status===s)&&(!v||r.dataset.service===v)&&(!sv||r.dataset.severity===sv);
      r.style.display=ok?'':'none'; if(r.nextDetail) r.nextDetail.style.display=ok?'':'none'; n+=ok});
    el.querySelector('#cn').textContent = `${n} of ${C.length} checks`; };
  el.querySelectorAll('input,select').forEach(i=>i.oninput=apply); apply();
}
function STATUS_ORDER(s){ return ['FAIL','ERROR','MANUAL','PASS','MUTED','NOT_APPLICABLE','NO_RESOURCES'].indexOf(s); }

function renderCompliance(){
  const el = document.getElementById('compliance');
  if (!DATA.frameworks.length){ el.innerHTML = `<div class="card"><h2>No compliance framework selected</h2><p class="muted">Run with <code>--compliance &lt;framework&gt;</code> (see <code>--list-compliance</code>) to evaluate requirements.</p></div>`; return; }
  el.innerHTML = `<div class="filters"><select id="fwsel">${DATA.frameworks.map((f,i)=>`<option value="${i}">${esc(f.name)}</option>`).join('')}</select>
    <select id="rqs"><option value="">all statuses</option>${['FAIL','ERROR','MANUAL','PASS','NOT_APPLICABLE'].map(k=>`<option value="${k}">${ST[k].label}</option>`).join('')}</select>
    <input type="search" id="rqq" placeholder="Search requirements..."><span class="count" id="rqn"></span></div><div id="fwbody"></div>`;
  const draw = ()=>{
    const fw = DATA.frameworks[+el.querySelector('#fwsel').value], s = el.querySelector('#rqs').value, q = el.querySelector('#rqq').value.toLowerCase();
    const rc = count(fw.requirements,'status');
    const reqs = fw.requirements.filter(r=>(!s||r.status===s)&&(!q||(r.id+' '+r.name+' '+r.description+' '+r.checks.join(' ')).toLowerCase().includes(q)));
    const groups = groupBy(reqs,'group');
    el.querySelector('#rqn').textContent = `${reqs.length} of ${fw.requirements.length} requirements`;
    el.querySelector('#fwbody').innerHTML = `<div class="card"><div class="fw-head"><h2>${esc(fw.name)} <span class="muted small">v${esc(fw.version)}</span></h2>
      <span class="score">${pct(rc.PASS||0,(rc.PASS||0)+(rc.FAIL||0))}%</span></div><p class="muted small">${esc(fw.description)}</p>
      ${legend(['PASS','FAIL','ERROR','MANUAL','NOT_APPLICABLE'].filter(k=>rc[k]), rc)}
      <div class="stack big">${['PASS','FAIL','ERROR','MANUAL','NOT_APPLICABLE'].filter(k=>rc[k]).map(k=>`<i style="width:${rc[k]*100/fw.requirements.length}%;background:${ST[k].color}" data-tip="${ST[k].icon} ${ST[k].label}: ${rc[k]} requirements"></i>`).join('')}</div>
      <p class="muted small">Score = requirements PASS / (PASS + FAIL). MANUAL = no automated Azure check (evidence needed); Not applicable = mapped checks found no in-scope resources.</p></div><div style="height:16px"></div>` +
      Object.entries(groups).map(([g,rs])=>`<div class="card" style="margin-bottom:16px"><h2>${esc(g||fw.group_by||'Requirements')}</h2>
      <table><thead><tr><th>Status</th><th>Requirement</th><th>Checks</th><th>Pass</th><th>Fail</th></tr></thead><tbody>
      ${rs.map(r=>`<tr><td data-v="${STATUS_ORDER(r.status)}">${badge(r.status)}</td><td><b>${esc(r.id)}</b> ${esc(r.name)}<div class="muted small">${esc(r.description)}</div></td>
      <td class="small">${r.checks.length?r.checks.map(c=>`<button class="link small" data-go="chk:${esc(c)}">${esc(c)}</button>`).join('<br>'):'<span class="muted">manual evidence</span>'}</td>
      <td>${r.findings.PASS}</td><td>${r.findings.FAIL}</td></tr>`).join('')}</tbody></table></div>`).join('');
    el.querySelectorAll('#fwbody table').forEach(sortable);
  };
  el.querySelectorAll('.filters select,.filters input').forEach(i=>i.oninput=draw); draw();
}

function renderFindings(){
  const F = DATA.findings, el = document.getElementById('findings');
  el.innerHTML = `<div class="filters">
    <input type="search" id="fq" placeholder="Search findings...">
    <select id="fs"><option value="">all statuses</option>${STACK.filter(k=>F.some(f=>f.status===k)).map(k=>`<option value="${k}">${ST[k].label}</option>`).join('')}</select>
    <select id="fe"><option value="">all severities</option>${SEVS.map(s=>`<option>${s}</option>`).join('')}</select>
    <select id="fv">${options(F.map(f=>f.service)).replace('>all<','>all services<')}</select>
    <select id="fb">${options(F.map(f=>f.subscription)).replace('>all<','>all subscriptions<')}</select>
    <select id="fr">${options(F.map(f=>f.resource_group).filter(Boolean)).replace('>all<','>all resource groups<')}</select>
    <select id="fc">${options(F.map(f=>f.check_id)).replace('>all<','>all checks<')}</select>
    <button class="themebtn" id="fx">Clear</button><button class="themebtn" id="fcsv">Export CSV</button>
    <span class="count" id="fn"></span></div>
    <table id="ft"><thead><tr><th>Status</th><th>Severity</th><th>Check</th><th>Subscription</th><th>Resource group</th><th>Resource</th><th>Location</th><th>Detail</th></tr></thead><tbody></tbody></table>`;
  const tb = el.querySelector('#ft tbody');
  const LIMIT = 2000;
  const get = id => el.querySelector(id).value;
  let current = [];
  const apply = ()=>{
    const q=get('#fq').toLowerCase(), s=get('#fs'), e=get('#fe'), v=get('#fv'), b=get('#fb'), r=get('#fr'), c=get('#fc');
    current = F.filter(f=>(!s||f.status===s)&&(!e||f.severity===e)&&(!v||f.service===v)&&(!b||f.subscription===b)&&(!r||f.resource_group===r)&&(!c||f.check_id===c)
      &&(!q||(f.check_id+' '+f.resource_name+' '+f.resource_id+' '+f.message+' '+f.location).toLowerCase().includes(q)));
    tb.innerHTML = current.slice(0,LIMIT).map(f=>`<tr><td data-v="${STATUS_ORDER(f.status)}">${badge(f.status)}</td><td data-v="${SEVS.indexOf(f.severity)}">${sev(f.severity)}</td>
      <td><code class="small">${esc(f.check_id)}</code></td><td class="small">${esc(f.subscription)}</td><td class="small">${esc(f.resource_group)}</td>
      <td class="small" title="${esc(f.resource_id)}">${esc(f.resource_name||f.resource_id)}</td><td class="small">${esc(f.location)}</td><td class="small">${esc(f.message)}</td></tr>`).join('');
    el.querySelector('#fn').textContent = `${current.length} of ${F.length} findings` + (current.length>LIMIT?` (showing first ${LIMIT}; refine filters)`:'');
  };
  el.querySelectorAll('input,select').forEach(i=>i.oninput=apply);
  el.querySelector('#fx').onclick = ()=>{ el.querySelectorAll('input,select').forEach(i=>i.value=''); apply(); };
  el.querySelector('#fcsv').onclick = ()=>{
    const cols=['status','severity','check_id','service','subscription','subscription_id','resource_group','resource_name','resource_id','location','message'];
    const csv=[cols.join(',')].concat(current.map(f=>cols.map(k=>'"'+String(f[k]??'').replace(/"/g,'""')+'"').join(','))).join('\n');
    const a=document.createElement('a'); a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv'})); a.download='findings.csv'; a.click();
  };
  sortable(el.querySelector('#ft'));
  window.filterFindings = (field,val)=>{ el.querySelectorAll('input,select').forEach(i=>i.value=''); el.querySelector(field).value=val; apply(); show('findings'); };
  apply();
}

// cross-links: data-go="svc:x" | "sub:x" | "rg:x" | "chk:x"
document.addEventListener('click', e=>{
  const g = e.target.closest('[data-go]'); if(!g) return;
  const [k,...rest] = g.dataset.go.split(':'), v = rest.join(':');
  filterFindings({svc:'#fv',sub:'#fb',rg:'#fr',chk:'#fc'}[k], v);
});

renderDash(); renderChecks(); renderCompliance(); renderFindings();
const initial = location.hash.slice(1); if (['dash','checks','compliance','findings'].includes(initial)) show(initial);
</script>
</body></html>
"""
