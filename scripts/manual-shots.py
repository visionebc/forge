#!/usr/bin/env python3
"""Pictures of the user manual, from a FORGE with example data (never from a real one):
    manual-shots.py <base url> <password file> <ids.json> [picture...]
ids.json gives the ids used in the paths below. Users: alex, sam (operators or admins) and maria (admin).
FORGE_RESOLVE="MAP forge.example.com:443 127.0.0.1:18190" sends the browser to a tunnel.
A mark is "css" or "css|text": the first visible element that matches and contains the text. The order gives the numbers of the legend."""
import base64, json, os, pathlib, re, subprocess, sys, tempfile, time, urllib.request
import websocket

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "static/manual"
# name: (path, marks, options). options: h = height, rows = rows kept in each table, js = run before, full = the whole screen, user
S = "summary|"
SHOTS = {
 "around": ("/", ["#burger", ".f-topbar input[type=search], .f-topbar input[name=q]", ".f-user-menu summary", ".f-nav a[href='/cves']", ".f-help-btn", ".f-side a[href^='/settings']", ".f-side a[href='/jobs']"], dict(full=1, h=1010)),
 "help": ("/cves", [".f-help-btn", "#help"], dict(h=520, js="document.querySelector('.f-help-btn').click()", late=1)),
 "signin": ("/login", ["#u", "#p", "button[type=submit], .login-card button"], dict(anon=1, h=620)),
 "dashboard": ("/", [".f-kpi", "h2|CVEs by mitigation", "h2|Signatures by", "h2|Highest-EPSS", "h2|Data sources"], dict(h=1150, rows=5)),
 "profile": ("/account", ["h2|password", "h2|permissions", "h2|wo-factor", "h2|token"], dict(h=1000, rows=4)),
 "jobs": ("/jobs", ["th|Kind", "th|Status", "th|Attempts", "th|Last error"], dict(rows=9, h=560)),
 "cves": ("/cves", ["button|Sync KEV", "h3|Track", "label|Search, input[name=q]", "thead tr + tr input, thead tr + tr select", "tbody a", "th|Applicability"], dict(rows=7, h=760)),
 "cve": ("/cves/CVE-2021-41773", [".badge-f|known, .badge-f|KEV, .badge-f", "h2|Description, h2|Summary", "h2|applicability", "h2|ontrols", "button|research case, a|research case, summary|research case"], dict(rows=4, h=1150)),
 "cases": ("/research", ["a|ctive cases, label|ctive cases, button|ctive cases", "summary|New research case, button|New research case, h2|New research case", "tbody a", "th|Status", "th|Review"], dict(h=520)),
 "case": ("/research/{case}", ["h2|Analysis", "h2|CVEs", "h2|ignatures", "h2|Notes", "h2|PoC on"], dict(rows=3, h=1330, js="document.querySelectorAll('div[style*=pre-wrap]').forEach(e=>{e.style.maxHeight='64px';e.style.overflow='hidden'})")),
 "poc": ("/research/{case}", ["label|Where", "label|Target", "label|Request to prove", "button|Run the PoC", "th|Outcome, th|Result"], dict(rows=8, h=900, at="h2|PoC on")),
 "trace": ("/research/{case}/trace", ["a|JSON", "h2|Calls, h2|step", "h2|Jobs"], dict(h=900, js="[...document.querySelectorAll('#main details')].slice(8).forEach(d=>d.remove())")),
 "atlas": ("/ai/chat/{chat}", ["h2|Chats", "h2|Can my", "summary|Knowledge base", "button|Run", "textarea[name=message]"], dict(h=900)),
 "ai_review": ("/ai/review", ["th|Agent", "th|Subject", "a|Review, th|Review"], dict(rows=6, h=520)),
 "ai_task": ("/ai/tasks/{task}", ["h2|output, h2|Output", "button|Accept"], dict(h=900)),
 "signatures": ("/signatures", ["a|New signature", "tbody a", "th|For", "th|State", "th|Last run"], dict(rows=9, h=640)),
 "new_signature": ("/signatures/new", ["input[name=slug]", "select[name=case_id]", "textarea[name=doc]", "button|Create draft"], dict(h=900, js="document.querySelector('textarea[name=doc]').rows=22")),
 "signature": ("/signatures/{sig}", [".badge-f", "button|→, form[action*=transition]", "a|Validation", "h2|document"], dict(h=640)),
 "signature_corpus": ("/signatures/{sig}", ["input[name=name]", "select[name=kind]", "input[name=path]", "button|Add"], dict(rows=5, h=980, at="h2|test corpus", js="document.querySelectorAll('details').forEach(d=>{if(d.innerText.includes('Add test case'))d.open=true})")),
 "signature_validation": ("/signatures/{sig}", ["button|Validate on", "button|lab FortiWebs", "th|Run"], dict(rows=5, h=520, at="h2|Validation lab")),
 "validation": ("/runs/{run}", ["h1 .badge-f, .badge-f", ".f-kpi", "h2|Per-case"], dict(rows=9, h=880)),
 "controls": ("/controls?product=fortiweb", ["a|All", "th|Control", "th|When", "a|Create draft"], dict(rows=5, h=760)),
 "feeds": ("/feeds", ["h2|Addresses", "h2|Add entries", "h2|Entries"], dict(h=1050)),
 "corpus": ("/corpus", ["thead tr + tr select", "th|Request", "th|Expect"], dict(rows=9, h=640)),
 "capabilities": ("/capabilities", ["tbody a", "th|Source", "th|Regex", "h2|Lab FortiWebs", "button|Measure"], dict(h=860)),
 "packages": ("/packages", ["tbody a", "h2|Build package", "input[name=version]", "button|Build", "h2|Verify"], dict(rows=5, h=1100, js="[...document.querySelectorAll('input[name=sig]')].slice(5).forEach(i=>i.closest('label,div').remove())")),
 "package": ("/packages/{pkg}", [".badge-f|valid", "a|Download", "button|Revoke", "h2|Contents", "h2|Deployed"], dict(rows=5, h=1050)),
 "coverage": ("/coverage", [".f-kpi", "th|State", "h2|Record coverage"], dict(h=960)),
 "ips": ("/ips", ["tbody a|fgt-office", "a.mono|CVE", "th|Protected networks", "th|What to do"], dict(rows=9, h=900)),
 "vendor_signatures": ("/vendor-signatures", ["tbody a|fweb-01", "th|Signature", "a.mono|CVE", "th|Devices that have it"], dict(rows=9, h=1000)),
 "cve_ips": ("/cves/CVE-2024-4577", ["b|fgt-office", ".badge-f|IPS: blocks", ".mono|203", "b|fgt-branch"], dict(h=560, at="h2|FortiGate IPS")),
 "ares": ("/ares", ["a|New test", "a|Overview", ".f-kpi", "h2|Proven"], dict(rows=6, h=880)),
 "ares_new": ("/ares/new", ["a|Security checks", "select[name=asset]", "legend|Scenarios", "input[name=rps]", "h2|It stops", "button|See the plan"], dict(h=1200)),
 "ares_plan": ("PLAN", ["h2|Plan", "th|Address", "h2|Checks", "button|Start"], dict(h=900)),
 "ares_runs": ("/ares/runs", ["select[name=state]", "th|Verdict", "tbody a"], dict(rows=9, h=700)),
 "ares_run": ("/ares/runs/{ares}", [".badge-f|failed, .badge-f|passed", "button|Test again", "h2|Every request", "th|Outcome"], dict(rows=8, h=1050)),
 "ares_compare": ("/ares/compare?a={ares_a}&b={ares_b}", ["h2 a|#", ".badge-f|different"], dict(rows=9, h=860)),
 "ares_assets": ("/ares/assets", ["a|New asset", "tbody a", "th|Engagement", "th|Last", "button|Disable"], dict(rows=7, h=640)),
 "ares_asset": ("/ares/assets/{asset}", [], dict(h=1000, at="h2|Settings")),
 "ares_campaigns": ("/ares/campaigns", ["button|Start now", "h3|Tests", "h3|Last launches", "h2|New campaign"], dict(h=1000, js="[...document.querySelectorAll('section.f-card')].filter(s=>s.innerText.includes('fortiweb-lab1')&&s.querySelector('h3')).forEach(s=>s.remove())")),
 "ares_scenarios": ("/ares/scenarios", ["summary", "details[open] p, details[open] summary + *", "th|Expected"], dict(h=760, js="document.querySelector('#main details').open=true")),
 "ares_captures": ("/ares/captures?id={cap}", ["input[type=file]", ".f-kpi", "figure", "a|Load test"], dict(h=960)),
 "ares_report": ("/ares/report?days=30", ["input[name=days]", "a|PDF", "h2|Proven", "h2|Tests"], dict(rows=6, h=880)),
 "ares_runners": ("/ares/runners", ["h2|ARES is", "th|State", "th|Networks", "button|Register"], dict(h=620, user="maria")),
 "engagements": ("/engagements", ["button|New engagement", "tbody a", "th|Authorised"], dict(h=420)),
 "engagement": ("/engagements/{eng}", ["h2|Details", "h2|Authorisation", "h2|Scope", "a|Report"], dict(h=1250, user="sam")),
 "lab": ("/manual?e={eng}", ["select[name=e]", "h2|Scope", "h2|Tools", "h2|ATLAS, summary|ATLAS, button|ATLAS", "h2|Recent"], dict(rows=5, h=1150)),
 "proxy": ("/manual/proxy", ["h2|Session", "h2|Connect", "h2|Scope in force"], dict(h=800, js="document.querySelectorAll('#main code').forEach(c=>{if(/^[0-9a-f]{12,}$/i.test(c.textContent))c.textContent='••••••••••••'})")),
 "repeater": ("/manual/repeater?from={own}", ["h1 ~ *|Session", "h2|Request", "button|Send", "h2|Response", "h2|Recent"], dict(rows=4, h=1050, js="RESPONSE")),
 "fuzzer": ("/manual/fuzzer", ["input[name=url]", "textarea[name=payloads]", "input[name=max_requests]", "button|Start fuzzing"], dict(h=900, js="document.querySelector('[name=url]').value='https://shop.lab.example/products?page=FUZZ';document.querySelector('[name=payloads]').value='1\\n0\\n-1\\n99999\\nabc'")),
 "fuzz_run": ("/manual/fuzzer/{fz}", ["h2|By status", "h2|Response lengths, h3|Response lengths", "h2|Results"], dict(h=760)),
 "history": ("/manual/history", ["thead tr + tr input", "th|Tool", "tbody a", "th|Scope"], dict(h=600)),
 "flow": ("/manual/flow/{other}", ["a|Send to Repeater", "a|Send to Fuzzer", "a|Compare", "button|Save as evidence", "h2|Request"], dict(h=1000)),
 "compare": ("/manual/compare?a={own}&b={other}", [], dict(h=780)),
 "evidence": ("/manual/evidence", ["select[name=e]", "summary|Add a note", "th|Label", "th|sha256"], dict(h=460)),
 "evidence_item": ("/manual/evidence/{note}", ["dl, h1", "button|Sanitize"], dict(h=700)),
 "findings": ("/manual/findings", ["button|New finding", "th|Severity", "th|Status", "th|Source"], dict(h=460)),
 "finding": ("/manual/findings/{f1}", ["h2|Lifecycle", "label|Description", "label|Impact", "label|Recommendation", "h2|Evidence"], dict(h=1350)),
 "pentest_report": ("/engagements/{eng}/report", ["button|Print", "h2|Scope", "h2|Methodology", "h2|Findings"], dict(h=1100)),
 "tools": ("/manual/tools", ["a|SBOM", "th|Tool", "th|Status", "th|Licence"], dict(rows=8, h=760)),
}
for name, path, marks, h in [
 ("update", "update", ["#this-node td b", "#this-node .badge-f", "#pkgfile", ".f-staged .f-checks", ".f-staged button|Apply", "h2|Recent"], 1080), ("audit", "audit?q=engagement", [".badge-f|intact", "input[name=q]", "th|Action"], 640), ("trust", "trust-store", ["h2|Import", "h2|Test", "h2|Trusted CAs"], 980),
 ("webcert", "web-cert", ["h2|Docker"], 460), ("proxy", "proxy", ["input[name=enabled]", "input[name=url]", "textarea[name=bypass]", "button|Save"], 860), ("backup", "backup", ["h2|Passphrase", "h2|SATOM", "h2|Last backup"], 1050),
 ("diagnostics", "diagnostics", ["h1 ~ *|warning", "a|Also test", "th|State", "th|Fix"], 860), ("users", "users", ["tbody tr td", "summary|Edit", "th|2FA", "h2|Add user"], 1100),
 ("permissions", "permissions", ["th|Permission", "th|Operator", "th|holding"], 760), ("tokens", "tokens", ["h2|Issue", "select[name=account]", "h2|All keys", "button|Revoke"], 1050),
 ("trusted", "trusted-hosts", ["h1 ~ *|connected from", "th|Allowed", "th|Edit"], 760), ("policy", "password-policy", ["h2|Rules", "button|Save policy", "h2|In force"], 860),
 ("sources", "auth-sources", ["h1 ~ *|Order now", "h2|New directory", "h2|Active Directory"], 1350), ("integrations", "integrations", ["h2|Connect to", "h2|Connections", "h2|Fortinet"], 1050),
 ("veyrs", "integrations/veyrs", ["label|Direct", "label|Via VEYRS", "h2|VEYRS connection", "h2|Recent"], 1150), ("lab", "lab", ["h2|Configured", "th|Build", "h2|Add or"], 960),
 ("ai", "ai", ["h2|Providers", "button|Test", "summary|Add provider", "h2|Data policy"], 620), ("agents", "ai/agents", ["h2|How they", "h3|", "summary|Exact"], 1000),
 ("knowledge", "ai/knowledge", ["h2|What is in", "h2|How a question", "h2|Embedding model"], 1250), ("chat", "ai/chat", ["h2|Autonomy", "button|Save"], 640), ("signing", "signing", ["h2|Replace, h2|Create", "h2|Keys", "button|Revoke"], 760)]:
    SHOTS["set_" + name] = ("/settings/" + path, marks, dict(h=h, rows=6 if name != "users" else 7, user="maria"))
# The answer a send would show: the example server does not exist.
RESPONSE = """fetch('/manual/flow/%s').then(r=>r.text()).then(t=>{const d=new DOMParser().parseFromString(t,'text/html');const b=[...d.querySelectorAll('pre')].pop();
 const h=[...document.querySelectorAll('h2')].find(x=>x.innerText.includes('Response'));let n=h.nextElementSibling;n.outerHTML='<p><span class="f-badge b-ok">HTTP 200</span> · 31 ms</p><h3>Body</h3><pre class="f-pre">'+b.innerHTML+'</pre>'})"""
MARK = r"""(marks)=>{ const miss=[]; const vis=e=>{const r=e.getBoundingClientRect();return r.width>0&&r.height>0};
 const st=document.createElement('style');st.textContent='.mm{position:absolute;z-index:99999;width:25px;height:25px;border-radius:50%;background:#c8102e;color:#fff;font:700 14px/25px system-ui;text-align:center;box-shadow:0 0 0 2.5px #fff,0 1px 5px #0007}';document.head.append(st);
 const used=[]; marks.forEach((m,i)=>{let el=null;for(const alt of m.split(/, (?=[^)]*(?:$|,|\|))/)){const k=alt.indexOf('|');const css=k<0?alt:alt.slice(0,k),txt=k<0?'':alt.slice(k+1);
   el=[...document.querySelectorAll(css)].find(e=>vis(e)&&(!txt||e.textContent.includes(txt))&&!(e.closest('.f-side')&&!window.FULL));if(el)break}
  if(!el){miss.push((i+1)+': '+m);return} if(/^(INPUT|SELECT|TEXTAREA)$/.test(el.tagName)&&el.type!='checkbox'&&el.type!='radio'&&el.closest('label')&&el.closest('label').firstChild!==el)el=el.closest('label');
  let r=el.getBoundingClientRect();const host=el.closest('[popover]:popover-open')||document.body;const hb=host===document.body?{left:-scrollX,top:-scrollY}:host.getBoundingClientRect();
  let x=r.left-29,y=r.top+Math.min(r.height/2,16)-13;const M=document.getElementById('main');const lim=(M&&!window.FULL?M.getBoundingClientRect().left:0)+3;
  if(el.closest('td')||el.closest('nav')&&window.FULL){x=Math.max(lim,r.left-26);y=r.top+r.height/2-13}else if(/^(A|BUTTON|TH|SUMMARY)$/.test(el.tagName)||x<lim||el.closest('.badge-f')){x=Math.max(lim,r.left-13);y=r.top-19}
  if(host!==document.body){x=hb.left+hb.width-34;y=hb.top+9}
  if(host===document.body){while(used.some(u=>Math.abs(u[0]-x)<27&&Math.abs(u[1]-y)<27))x+=29;used.push([x,y])}
  const b=document.createElement('b');b.className='mm';b.textContent=i+1;b.style.left=(x-hb.left)+'px';b.style.top=Math.max(2,y-hb.top)+'px';host.append(b)}); return miss }"""

def main():
    base, pw, ids = sys.argv[1].rstrip("/"), open(sys.argv[2]).read().strip(), json.load(open(sys.argv[3]))
    want = sys.argv[4:] or list(SHOTS)
    export = ROOT / "scripts/public-export.sh"   # what may never be in a public file, when that list is here
    bad = re.search(r"(?m)^BAD='(.*)'$", export.read_text())[1] if export.exists() else None
    OUT.mkdir(exist_ok=True)
    port = int(os.environ.get("CDP_PORT", 9341)); prof = tempfile.mkdtemp()
    cmd = ["chromium", "--headless=new", "--no-sandbox", "--disable-gpu", "--ignore-certificate-errors", f"--remote-debugging-port={port}", f"--remote-allow-origins=http://127.0.0.1:{port}", f"--user-data-dir={prof}", "about:blank"]
    if os.environ.get("FORGE_RESOLVE"): cmd.insert(1, "--host-resolver-rules=" + os.environ["FORGE_RESOLVE"])
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); wrong = 0
    try:
        for _ in range(60):
            try: tab = [t for t in json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json")) if t["type"] == "page"][0]; break
            except Exception: time.sleep(.2)
        ws = websocket.create_connection(tab["webSocketDebuggerUrl"], timeout=40); n = 0
        def cdp(method, **params):
            nonlocal n; n += 1; ws.send(json.dumps({"id": n, "method": method, "params": params}))
            while (m := json.loads(ws.recv())).get("id") != n: pass
            return m.get("result", {})
        def js(e): 
            r = cdp("Runtime.evaluate", expression=e, returnByValue=True, awaitPromise=True, userGesture=True)
            if "exceptionDetails" in r: raise RuntimeError(r["exceptionDetails"].get("exception", {}).get("description", "")[:300])
            return r["result"].get("value")
        def go(url):
            cdp("Page.navigate", url=url); time.sleep(.25)
            for _ in range(60):
                if js("document.readyState") == "complete": break
                time.sleep(.1)
            time.sleep(.25)
        def size(w, h): cdp("Emulation.setDeviceMetricsOverride", width=w, height=h, deviceScaleFactor=1.35, mobile=False)
        cdp("Page.enable"); size(1300, 900); who = None
        def login(user):
            nonlocal who
            if who == user: return
            cdp("Network.clearBrowserCookies"); go(base + "/login"); js("localStorage.setItem('forge-theme','light')")
            if user:
                js(f"document.getElementById('u').value={json.dumps(user)};document.getElementById('p').value={json.dumps(pw)};document.querySelector('form').submit()"); time.sleep(1.2)
            who = user
        for name in sorted(want, key=lambda k: (SHOTS[k][2].get("user", "alex"), bool(SHOTS[k][2].get("anon")))):
            path, marks, o = SHOTS[name]; full = o.get("full") or o.get("anon")
            login(None if o.get("anon") else o.get("user", "alex")); size(1280 if o.get("full") else 760 if o.get("anon") else 1300, o["h"] if o.get("full") else max(900, o.get("h", 0) + 40))
            if path == "PLAN":
                go(base + f"/ares/new?asset={ids['asset']}"); js("document.querySelector('form[action=\"/ares/plan\"]').submit()"); time.sleep(1.5)
            else: go(base + re.sub(r"\{(\w+)\}", lambda m: ids[m[1]], path))
            js("document.querySelectorAll('meta[http-equiv=refresh]').forEach(e=>e.remove());window.stop()")
            if not full: js("const y=document.createElement('style');y.textContent='.f-side,.f-topbar,.f-footer,.f-settings-nav{display:none!important}.f-settings-layout{display:block!important}body,.f-shell,.f-layout,main{display:block!important;margin:0!important}#main{width:1240px!important;max-width:none!important;margin:0!important;padding:26px 34px 20px 40px!important}';document.head.append(y)")
            else: js("window.FULL=1")
            js(f"document.querySelectorAll('#main table tbody').forEach(b=>[...b.rows].slice({o.get('rows', 12)}).forEach(r=>r.remove()))")
            code = o.get("js")
            if code == "RESPONSE": code = RESPONSE % ids["own"]
            if code: js(code + ";0"); time.sleep(.4)
            top = 0
            if o.get("at"):   # start at that heading: what is above it goes
                js("(t=>{const [c,x]=t.split('|');let e=[...document.querySelectorAll(c)].find(e=>e.textContent.includes(x));const k=e.closest('section,.f-card')||e;let p=k;while(p&&p.id!=='main'){let s=p.previousElementSibling;while(s){const z=s.previousElementSibling;s.remove();s=z}p=p.parentElement}})(" + json.dumps(o["at"]) + ")")
            miss = js(f"({MARK})({json.dumps(marks)})")
            box = js("(()=>{const m=document.getElementById('main')||document.body,r=m.getBoundingClientRect();return [r.left,r.top+scrollY,r.width,Math.max(r.height,0)]})()")
            if o.get('full'): box = [0, 0, 1280, 10**6]
            if o.get('anon'): box = js("(()=>{const r=document.querySelector('.login-card').getBoundingClientRect();return [r.left-60,r.top-30,r.width+120,r.height+60]})()")
            h = min(int(box[3]), o.get("h", 900)); size(1280 if o.get("full") else 760 if o.get("anon") else 1300, h if o.get("full") else max(900, h + 40)); time.sleep(.15)
            text = js("document.body.innerText + ' ' + [...document.querySelectorAll('input,textarea')].filter(e=>e.type!='password'&&e.type!='hidden').map(e=>e.value).join(' ')")
            hit = sorted({m[0] for m in re.finditer(bad, text)}) if bad else []
            img = cdp("Page.captureScreenshot", format="webp", quality=80, captureBeyondViewport=True, clip=dict(x=box[0], y=box[1], width=box[2], height=h, scale=1))["data"]
            (OUT / f"{name}.webp").write_bytes(base64.b64decode(img))
            wrong += bool(miss or hit)
            print(f"{name:22} {len(img) * 3 // 4096:4} KB {int(box[2])}x{h}", *(["MISSING " + "; ".join(miss)] if miss else []), *([f"NOT PUBLIC {hit}"] if hit else []), flush=True)
    finally: proc.terminate()
    sys.exit(bool(wrong))
main()
