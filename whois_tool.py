"""
WHOIS Lookup Tool — Educational
Made by Karanam Shrivasta
LinkedIn: linkedin.com/in/karanam-shrivasta
GitHub  : github.com/mrshrivasta

⚠ Use only on domains you own or have permission to query.
  pip install flask python-whois dnspython requests
  python whois_tool.py --web
"""

import sys, re, json, socket, threading, argparse, concurrent.futures
from datetime import datetime

try:
    import whois
    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False

try:
    import dns.resolver
    HAS_DNS = True
except ImportError:
    HAS_DNS = False

try:
    import requests
    HAS_REQ = True
except ImportError:
    HAS_REQ = False


# ── helpers ───────────────────────────────────────────────────────────────────
def clean(v):
    if v is None: return "—"
    if isinstance(v, list): v = v[0]
    if isinstance(v, datetime): return v.strftime("%Y-%m-%d %H:%M UTC")
    return str(v).strip() or "—"

def days_until(d):
    if not d: return None
    if isinstance(d, list): d = d[0]
    try: return (d - datetime.utcnow()).days
    except: return None


# ── WHOIS ─────────────────────────────────────────────────────────────────────
def do_whois(domain):
    domain = domain.strip().lower().removeprefix("http://").removeprefix("https://").split("/")[0]
    if not HAS_WHOIS:
        return {"error": "python-whois not installed. Run: pip install python-whois"}
    try:
        w = whois.whois(domain)
        exp = days_until(w.expiration_date)
        return {
            "domain":       clean(w.domain_name),
            "registrar":    clean(w.registrar),
            "created":      clean(w.creation_date),
            "updated":      clean(w.updated_date),
            "expires":      clean(w.expiration_date),
            "days_left":    exp,
            "status":       clean(w.status),
            "name_servers": [s.lower() for s in (w.name_servers or [])],
            "org":          clean(w.org),
            "country":      clean(w.country),
            "emails":       list(set(w.emails)) if w.emails else [],
            "dnssec":       clean(w.dnssec),
            "raw":          w.text[:3000] if hasattr(w, "text") else "",
        }
    except Exception as e:
        return {"error": str(e)}


# ── DNS records ───────────────────────────────────────────────────────────────
def do_dns(domain):
    domain = domain.strip().lower().removeprefix("http://").removeprefix("https://").split("/")[0]
    out = {}
    types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"]
    if HAS_DNS:
        r = dns.resolver.Resolver()
        r.timeout = 3; r.lifetime = 3
        for t in types:
            try:
                ans = r.resolve(domain, t)
                out[t] = [str(a) for a in ans]
            except Exception:
                out[t] = []
    else:
        try:
            out["A"] = [i[4][0] for i in socket.getaddrinfo(domain, None, socket.AF_INET)]
        except: out["A"] = []
    return out


# ── IP info ───────────────────────────────────────────────────────────────────
def do_ipinfo(ip):
    if HAS_REQ:
        try:
            r = requests.get(f"https://ipinfo.io/{ip}/json", timeout=5,
                             headers={"User-Agent": "whois-edu-tool"})
            return r.json()
        except: pass
    return {"ip": ip}


# ── SSL cert ──────────────────────────────────────────────────────────────────
def do_ssl(domain):
    import ssl
    ctx = ssl.create_default_context()
    try:
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(5)
            s.connect((domain, 443))
            cert = s.getpeercert()
        subj = dict(x[0] for x in cert.get("subject", []))
        iss  = dict(x[0] for x in cert.get("issuer", []))
        nb   = cert.get("notBefore", "")
        na   = cert.get("notAfter", "")
        sans = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]
        def parse_ssl_date(s):
            try: return datetime.strptime(s, "%b %d %H:%M:%S %Y %Z")
            except: return None
        exp = parse_ssl_date(na)
        days = (exp - datetime.utcnow()).days if exp else None
        return {
            "subject":    subj.get("commonName", "—"),
            "issuer":     iss.get("organizationName", "—"),
            "valid_from": nb, "valid_to": na,
            "days_left":  days, "sans": sans[:20],
            "serial":     cert.get("serialNumber", "—"),
        }
    except Exception as e:
        return {"error": str(e)}


# ── bulk WHOIS ────────────────────────────────────────────────────────────────
def do_bulk(domains, workers=10):
    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(do_whois, d): d for d in domains}
        for f in concurrent.futures.as_completed(futs):
            results[futs[f]] = f.result()
    return results


# ── CLI ───────────────────────────────────────────────────────────────────────
def cli_mode():
    ap = argparse.ArgumentParser(description="WHOIS Lookup — Karanam Shrivasta")
    ap.add_argument("--web", action="store_true")
    ap.add_argument("--domain", default="google.com")
    ap.add_argument("--dns",    action="store_true")
    ap.add_argument("--ssl",    action="store_true")
    ap.add_argument("--ip",     action="store_true")
    args = ap.parse_args()

    if args.web: web_mode(); return

    print(f"\n{'═'*55}")
    print(f"  WHOIS Lookup Tool — Karanam Shrivasta")
    print(f"  github.com/mrshrivasta  ⚠ Educational use only")
    print(f"{'═'*55}\n")

    w = do_whois(args.domain)
    if "error" in w:
        print(f"  Error: {w['error']}")
    else:
        for k, v in w.items():
            if k in ("raw",): continue
            print(f"  {k:<15} {v}")

    if args.dns:
        print(f"\n  DNS Records:")
        for t, vals in do_dns(args.domain).items():
            if vals: print(f"  {t:<8} {vals}")

    if args.ssl:
        s = do_ssl(args.domain)
        print(f"\n  SSL:")
        for k, v in s.items(): print(f"  {k:<15} {v}")

    if args.ip:
        try:
            ip = socket.gethostbyname(args.domain)
            info = do_ipinfo(ip)
            print(f"\n  IP Info:")
            for k, v in info.items(): print(f"  {k:<15} {v}")
        except: pass

    print()


# ─────────────────────────────────────────────────────────────────────────────
# WEB APP  (5 pages)
# ─────────────────────────────────────────────────────────────────────────────
CSS = """
:root{--blue:#2563EB;--green:#059669;--red:#DC2626;--amber:#D97706;
      --purple:#7C3AED;--bg:#F8FAFC;--card:#fff;--bdr:#E2E8F0;
      --text:#0F172A;--muted:#64748B;--mono:'Courier New',monospace}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;
     background:var(--bg);color:var(--text);min-height:100vh}
/* sidebar */
.sb{position:fixed;top:0;left:0;width:210px;height:100vh;
    background:#1E293B;display:flex;flex-direction:column;z-index:100}
.sb-logo{padding:1.25rem;border-bottom:1px solid #334155}
.sb-logo .t{font-size:15px;font-weight:700;color:#F1F5F9}
.sb-logo .s{font-size:11px;color:#64748B;margin-top:3px}
.sb-nav{padding:.5rem 0;flex:1}
.nav-a{display:flex;align-items:center;gap:9px;padding:9px 1.25rem;
       font-size:13px;color:#94A3B8;text-decoration:none;
       border-left:3px solid transparent;transition:all .12s}
.nav-a:hover{color:#F1F5F9;background:#334155}
.nav-a.on{color:#93C5FD;background:#1E3A5F;border-left-color:#3B82F6}
.sb-foot{padding:1rem 1.25rem;border-top:1px solid #334155}
.sb-foot a{display:block;font-size:11px;color:#64748B;text-decoration:none;margin-bottom:3px}
.sb-foot a:hover{color:#94A3B8}
.sb-foot .by{font-size:11px;color:#475569;margin-bottom:6px}
/* main */
.main{margin-left:210px;padding:2rem;min-height:100vh}
.ph h1{font-size:20px;font-weight:700;margin-bottom:3px}
.ph p{font-size:13px;color:var(--muted);margin-bottom:1.25rem}
/* card */
.card{background:var(--card);border-radius:12px;border:1px solid var(--bdr);
      padding:1.25rem;margin-bottom:1rem}
.ct{font-size:11px;font-weight:700;color:var(--muted);text-transform:uppercase;
    letter-spacing:.6px;margin-bottom:.875rem}
/* disclaimer */
.disc{background:#FEF2F2;border:1px solid #FECACA;border-radius:10px;
      padding:.875rem 1.25rem;margin-bottom:1rem}
.disc .dt{font-size:12px;font-weight:700;color:#991B1B;margin-bottom:4px}
.disc .db{font-size:12px;color:#B91C1C;line-height:1.7}
/* form */
.fr{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:.875rem}
.fr label{font-size:13px;color:var(--muted)}
input,select,textarea{border:1px solid var(--bdr);border-radius:8px;
  padding:8px 12px;font-size:13px;font-family:inherit;
  background:#fff;color:var(--text)}
input:focus,select:focus,textarea:focus{outline:2px solid var(--blue);border-color:transparent}
/* button */
.btn{padding:8px 18px;border-radius:8px;border:none;font-size:13px;
     font-weight:600;cursor:pointer;transition:opacity .12s;display:inline-flex;align-items:center;gap:5px}
.btn:hover{opacity:.82}
.bl{background:var(--blue);color:#fff}
.br{background:var(--red);color:#fff}
.bg{background:#F1F5F9;color:var(--text);border:1px solid var(--bdr)}
.bpu{background:var(--purple);color:#fff}
/* stat grid */
.sg{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:8px;margin-bottom:1rem}
.sv{font-size:20px;font-weight:700}
.sl{font-size:11px;color:var(--muted);margin-top:2px}
/* table */
.tbl{width:100%;font-size:13px;border-collapse:collapse}
.tbl th{background:#F8FAFC;padding:9px 10px;text-align:left;font-size:11px;
        font-weight:700;color:var(--muted);text-transform:uppercase;
        letter-spacing:.4px;border-bottom:1px solid var(--bdr)}
.tbl td{padding:9px 10px;border-bottom:1px solid #F1F5F9;vertical-align:top}
.tbl tr:hover td{background:#F8FAFC}
/* kv table */
.kv td:first-child{color:var(--muted);font-size:12px;width:160px;padding:7px 8px}
.kv td:last-child{font-family:var(--mono);font-size:12px;font-weight:600;padding:7px 8px}
.kv tr{border-bottom:1px solid #F1F5F9}
.kv tr:last-child{border:none}
/* badges */
.bd{display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600}
.bg-ok{background:#DCFCE7;color:#166534}
.bg-warn{background:#FEF9C3;color:#854D0E}
.bg-err{background:#FEE2E2;color:#991B1B}
.bg-info{background:#DBEAFE;color:#1E40AF}
/* log */
.logbox{background:#0F172A;border-radius:10px;padding:1rem;font-family:var(--mono);
        font-size:11px;max-height:180px;overflow-y:auto;line-height:2;color:#64748B}
.lok{color:#4ADE80}.lwn{color:#FCD34D}.ler{color:#F87171}.lin{color:#60A5FA}
/* dns pill */
.pill{display:inline-block;background:#EFF6FF;color:#1D4ED8;border-radius:4px;
      padding:2px 7px;font-size:11px;font-family:var(--mono);margin:2px}
/* wm */
.wm{border-top:1px solid var(--bdr);padding-top:1rem;margin-top:.5rem;
    display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px}
.wm .n{font-size:13px;font-weight:700}
.wm .r{font-size:11px;color:var(--muted)}
.wm a{font-size:12px;color:var(--blue);text-decoration:none;margin-left:10px;font-weight:600}
/* progress */
.bwrap{height:5px;background:#E2E8F0;border-radius:3px;margin-bottom:.875rem;overflow:hidden}
.bbar{height:5px;border-radius:3px;background:var(--blue);width:0%;transition:width .2s}
/* spinner */
.spin{display:inline-block;width:14px;height:14px;border:2px solid #E2E8F0;
      border-top-color:var(--blue);border-radius:50%;animation:spin .6s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
@media(max-width:640px){.sb{width:100%;height:auto;position:relative}.main{margin-left:0;padding:1rem}}
"""

NAV = """
<nav class="sb">
  <div class="sb-logo">
    <div class="t">🔍 WHOIS Tool</div>
    <div class="s">Domain Intelligence v1.0</div>
  </div>
  <div class="sb-nav">
    <a href="/" class="nav-a {p0}">🔎 WHOIS Lookup</a>
    <a href="/dns" class="nav-a {p1}">📡 DNS Records</a>
    <a href="/ssl" class="nav-a {p2}">🔐 SSL / TLS Info</a>
    <a href="/bulk" class="nav-a {p3}">📋 Bulk Lookup</a>
    <a href="/about" class="nav-a {p4}">ℹ️ About / Help</a>
  </div>
  <div class="sb-foot">
    <div class="by">Made by Karanam Shrivasta</div>
    <a href="https://www.linkedin.com/in/karanam-shrivasta/" target="_blank">LinkedIn ↗</a>
    <a href="https://github.com/mrshrivasta" target="_blank">GitHub ↗</a>
  </div>
</nav>
"""

def shell(title, content, active=0):
    nav = NAV
    for i in range(5):
        nav = nav.replace(f"{{p{i}}}", "on" if i == active else "")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} | WHOIS Tool — Karanam Shrivasta</title>
<meta name="description" content="Free WHOIS lookup, DNS records, SSL checker and bulk domain tool. {title}. Built by Karanam Shrivasta.">
<meta name="keywords" content="whois lookup, dns records, ssl checker, domain info, bulk whois, subdomain, IP lookup, Karanam Shrivasta">
<meta name="author" content="Karanam Shrivasta">
<meta name="robots" content="index,follow">
<meta name="geo.region" content="IN">
<meta property="og:title" content="{title} | WHOIS Tool">
<meta property="og:type" content="website">
<script type="application/ld+json">
{{"@context":"https://schema.org","@type":"SoftwareApplication","name":"WHOIS Lookup Tool",
"author":{{"@type":"Person","name":"Karanam Shrivasta",
"url":"https://www.linkedin.com/in/karanam-shrivasta/",
"sameAs":["https://github.com/mrshrivasta"]}},
"applicationCategory":"UtilityApplication","offers":{{"@type":"Offer","price":"0"}}}}
</script>
<style>{CSS}</style>
</head>
<body>
{nav}
<main class="main">{content}</main>
</body></html>"""


# ── Page 1: WHOIS ─────────────────────────────────────────────────────────────
P_WHOIS = """
<div class="ph"><h1>🔎 WHOIS Lookup</h1>
<p>Query domain registration, registrar, expiry and contact info</p></div>

<div class="disc">
  <div class="dt">⚠️ Educational use only</div>
  <div class="db">Use only on domains you own or have permission to query.
  Karanam Shrivasta assumes zero liability for misuse.</div>
</div>

<div class="card">
  <div class="fr">
    <input id="domain" placeholder="example.com" style="flex:1;max-width:360px"
           onkeydown="if(event.key==='Enter')lookup()">
    <button class="btn bl" onclick="lookup()">Look up</button>
    <button class="btn bg" onclick="clear_()">Clear</button>
  </div>
  <div style="display:flex;gap:6px;flex-wrap:wrap">
    <button class="btn bg" style="font-size:11px;padding:5px 12px" onclick="quick('google.com')">google.com</button>
    <button class="btn bg" style="font-size:11px;padding:5px 12px" onclick="quick('github.com')">github.com</button>
    <button class="btn bg" style="font-size:11px;padding:5px 12px" onclick="quick('openai.com')">openai.com</button>
  </div>
</div>

<div id="loading" style="display:none" class="card">
  <div style="display:flex;align-items:center;gap:10px;color:var(--muted);font-size:13px">
    <div class="spin"></div> Querying WHOIS server...
  </div>
</div>

<div id="result" style="display:none">
  <div class="card">
    <div class="ct">Registration info</div>
    <table class="tbl kv" id="kv-table"></table>
  </div>
  <div class="card" id="ns-card" style="display:none">
    <div class="ct">Name servers</div>
    <div id="ns-list"></div>
  </div>
  <div class="card" id="exp-card">
    <div class="ct">Expiry status</div>
    <div id="exp-info"></div>
  </div>
  <div class="card">
    <div class="ct">Raw WHOIS output</div>
    <pre id="raw-out" style="font-family:var(--mono);font-size:11px;line-height:1.8;
         max-height:300px;overflow-y:auto;color:var(--muted);white-space:pre-wrap"></pre>
  </div>
</div>

<div id="err-box" style="display:none" class="card">
  <div style="color:var(--red);font-size:13px" id="err-msg"></div>
</div>

<div class="wm">
  <div><div class="n">Made by Karanam Shrivasta</div>
  <div class="r">Network Security Educator · Open Source Developer</div></div>
  <div><a href="https://www.linkedin.com/in/karanam-shrivasta/" target="_blank">LinkedIn</a>
  <a href="https://github.com/mrshrivasta" target="_blank">GitHub</a></div>
</div>

<script>
const FIELDS=[['domain','Domain'],['registrar','Registrar'],['org','Organisation'],
  ['country','Country'],['created','Created'],['updated','Last updated'],
  ['expires','Expires'],['days_left','Days until expiry'],['status','Status'],
  ['dnssec','DNSSEC'],['emails','Contact emails']];

async function lookup(){
  const d=document.getElementById('domain').value.trim();
  if(!d)return;
  document.getElementById('loading').style.display='block';
  document.getElementById('result').style.display='none';
  document.getElementById('err-box').style.display='none';
  const r=await fetch('/api/whois?domain='+encodeURIComponent(d));
  const data=await r.json();
  document.getElementById('loading').style.display='none';
  if(data.error){
    document.getElementById('err-msg').textContent='Error: '+data.error;
    document.getElementById('err-box').style.display='block'; return;
  }
  const tb=document.getElementById('kv-table'); tb.innerHTML='';
  FIELDS.forEach(([k,lbl])=>{
    let val=data[k];
    if(val===undefined||val===null||val==='—')return;
    if(Array.isArray(val))val=val.join(', ');
    if(k==='days_left'){
      const n=parseInt(val);
      const cls=n<30?'bg-err':n<90?'bg-warn':'bg-ok';
      val=`<span class="bd ${cls}">${n} days</span>`;
    }
    tb.innerHTML+=`<tr><td>${lbl}</td><td>${val}</td></tr>`;
  });
  const ns=data.name_servers||[];
  if(ns.length){
    document.getElementById('ns-card').style.display='block';
    document.getElementById('ns-list').innerHTML=ns.map(s=>`<span class="pill">${s}</span>`).join('');
  }
  document.getElementById('result').style.display='block';
  document.getElementById('raw-out').textContent=data.raw||'';
}

function quick(d){document.getElementById('domain').value=d;lookup();}
function clear_(){
  document.getElementById('domain').value='';
  document.getElementById('result').style.display='none';
  document.getElementById('err-box').style.display='none';
}
</script>
"""

# ── Page 2: DNS ───────────────────────────────────────────────────────────────
P_DNS = """
<div class="ph"><h1>📡 DNS Records</h1>
<p>Query A, AAAA, MX, NS, TXT, CNAME, SOA and CAA records</p></div>

<div class="card">
  <div class="fr">
    <input id="dns-d" placeholder="example.com" style="flex:1;max-width:360px"
           onkeydown="if(event.key==='Enter')dnsLookup()">
    <button class="btn bl" onclick="dnsLookup()">Query DNS</button>
  </div>
  <div class="ct" style="margin-bottom:6px">Record types</div>
  <div style="display:flex;gap:6px;flex-wrap:wrap" id="type-btns">
    <label style="font-size:12px;display:flex;align-items:center;gap:4px;cursor:pointer">
      <input type="checkbox" value="A"     checked style="accent-color:var(--blue)"> A</label>
    <label style="font-size:12px;display:flex;align-items:center;gap:4px;cursor:pointer">
      <input type="checkbox" value="AAAA"  checked style="accent-color:var(--blue)"> AAAA</label>
    <label style="font-size:12px;display:flex;align-items:center;gap:4px;cursor:pointer">
      <input type="checkbox" value="MX"    checked style="accent-color:var(--blue)"> MX</label>
    <label style="font-size:12px;display:flex;align-items:center;gap:4px;cursor:pointer">
      <input type="checkbox" value="NS"    checked style="accent-color:var(--blue)"> NS</label>
    <label style="font-size:12px;display:flex;align-items:center;gap:4px;cursor:pointer">
      <input type="checkbox" value="TXT"   checked style="accent-color:var(--blue)"> TXT</label>
    <label style="font-size:12px;display:flex;align-items:center;gap:4px;cursor:pointer">
      <input type="checkbox" value="CNAME" checked style="accent-color:var(--blue)"> CNAME</label>
    <label style="font-size:12px;display:flex;align-items:center;gap:4px;cursor:pointer">
      <input type="checkbox" value="SOA"   checked style="accent-color:var(--blue)"> SOA</label>
    <label style="font-size:12px;display:flex;align-items:center;gap:4px;cursor:pointer">
      <input type="checkbox" value="CAA"   checked style="accent-color:var(--blue)"> CAA</label>
  </div>
</div>

<div id="dns-load" style="display:none" class="card">
  <div style="display:flex;align-items:center;gap:10px;color:var(--muted);font-size:13px">
    <div class="spin"></div> Querying DNS...
  </div>
</div>

<div id="dns-result" style="display:none" class="card">
  <div class="ct" id="dns-domain-title">Records</div>
  <div id="dns-content"></div>
  <div style="margin-top:.875rem;display:flex;gap:8px">
    <button class="btn bg" onclick="exportDNS()" style="font-size:12px;padding:6px 14px">⬇ Export JSON</button>
    <button class="btn bg" onclick="copyDNS()" style="font-size:12px;padding:6px 14px">⎘ Copy</button>
  </div>
</div>

<div class="wm">
  <div><div class="n">Made by Karanam Shrivasta</div></div>
  <div><a href="https://www.linkedin.com/in/karanam-shrivasta/" target="_blank">LinkedIn</a>
  <a href="https://github.com/mrshrivasta" target="_blank">GitHub</a></div>
</div>

<script>
let dnsData={};
const TYPE_COLORS={A:'#DBEAFE',AAAA:'#EDE9FE',MX:'#D1FAE5',NS:'#FEF9C3',
  TXT:'#FFE4E6',CNAME:'#E0F2FE',SOA:'#F3F4F6',CAA:'#FEF3C7'};

async function dnsLookup(){
  const d=document.getElementById('dns-d').value.trim(); if(!d)return;
  const sel=[...document.querySelectorAll('#type-btns input:checked')].map(i=>i.value).join(',');
  document.getElementById('dns-load').style.display='block';
  document.getElementById('dns-result').style.display='none';
  const r=await fetch('/api/dns?domain='+encodeURIComponent(d)+'&types='+sel);
  dnsData=await r.json();
  document.getElementById('dns-load').style.display='none';
  document.getElementById('dns-domain-title').textContent='DNS records for '+d;
  const c=document.getElementById('dns-content'); c.innerHTML='';
  Object.entries(dnsData).forEach(([t,vals])=>{
    if(!vals||!vals.length)return;
    const bg=TYPE_COLORS[t]||'#F8FAFC';
    c.innerHTML+=`<div style="margin-bottom:1rem">
      <div style="font-size:11px;font-weight:700;color:var(--muted);text-transform:uppercase;
                  margin-bottom:6px;display:flex;align-items:center;gap:6px">
        <span style="background:${bg};padding:2px 8px;border-radius:4px">${t}</span>
        <span style="font-weight:400">${vals.length} record${vals.length>1?'s':''}</span>
      </div>
      ${vals.map(v=>`<div style="font-family:var(--mono);font-size:12px;padding:5px 0;
        border-bottom:1px solid #F1F5F9;color:var(--text)">${v}</div>`).join('')}
    </div>`;
  });
  document.getElementById('dns-result').style.display='block';
}

function exportDNS(){
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([JSON.stringify(dnsData,null,2)],{type:'application/json'}));
  a.download='dns_records.json';a.click();
}
function copyDNS(){
  let txt='';
  Object.entries(dnsData).forEach(([t,v])=>v.forEach(r=>txt+=`${t}\t${r}\n`));
  navigator.clipboard.writeText(txt);
}
</script>
"""

# ── Page 3: SSL ───────────────────────────────────────────────────────────────
P_SSL = """
<div class="ph"><h1>🔐 SSL / TLS Info</h1>
<p>Inspect SSL certificates — issuer, expiry, SANs and validity</p></div>

<div class="card">
  <div class="fr">
    <input id="ssl-d" placeholder="example.com" style="flex:1;max-width:360px"
           onkeydown="if(event.key==='Enter')sslLookup()">
    <button class="btn bl" onclick="sslLookup()">Check SSL</button>
  </div>
</div>

<div id="ssl-load" style="display:none" class="card">
  <div style="display:flex;align-items:center;gap:10px;color:var(--muted);font-size:13px">
    <div class="spin"></div> Connecting to port 443...
  </div>
</div>

<div id="ssl-result" style="display:none">
  <div class="card" id="ssl-status-card">
    <div style="display:flex;align-items:center;gap:12px">
      <div id="ssl-icon" style="font-size:32px"></div>
      <div>
        <div id="ssl-headline" style="font-size:16px;font-weight:700"></div>
        <div id="ssl-sub" style="font-size:12px;color:var(--muted);margin-top:2px"></div>
      </div>
    </div>
  </div>
  <div class="card">
    <div class="ct">Certificate details</div>
    <table class="tbl kv" id="ssl-table"></table>
  </div>
  <div class="card" id="sans-card">
    <div class="ct">Subject Alternative Names (SANs)</div>
    <div id="sans-list"></div>
  </div>
</div>

<div id="ssl-err" style="display:none" class="card">
  <div style="color:var(--red);font-size:13px" id="ssl-err-msg"></div>
</div>

<div class="wm">
  <div><div class="n">Made by Karanam Shrivasta</div></div>
  <div><a href="https://www.linkedin.com/in/karanam-shrivasta/" target="_blank">LinkedIn</a>
  <a href="https://github.com/mrshrivasta" target="_blank">GitHub</a></div>
</div>

<script>
async function sslLookup(){
  const d=document.getElementById('ssl-d').value.trim(); if(!d)return;
  document.getElementById('ssl-load').style.display='block';
  document.getElementById('ssl-result').style.display='none';
  document.getElementById('ssl-err').style.display='none';
  const r=await fetch('/api/ssl?domain='+encodeURIComponent(d));
  const data=await r.json();
  document.getElementById('ssl-load').style.display='none';
  if(data.error){
    document.getElementById('ssl-err-msg').textContent='SSL error: '+data.error;
    document.getElementById('ssl-err').style.display='block'; return;
  }
  const days=data.days_left;
  const ok=days>30,warn=days>0&&days<=30,exp=days<=0;
  document.getElementById('ssl-icon').textContent=ok?'✅':warn?'⚠️':'❌';
  document.getElementById('ssl-headline').textContent=
    ok?'Valid certificate':warn?`Expiring in ${days} days`:'Certificate expired!';
  document.getElementById('ssl-sub').textContent=
    `Issued by ${data.issuer||'Unknown'} · Valid to ${data.valid_to||'?'}`;

  const rows=[['Subject',data.subject],['Issuer',data.issuer],
    ['Valid from',data.valid_from],['Valid to',data.valid_to],
    ['Days remaining',days!=null?days+' days':'—'],['Serial',data.serial]];
  const tb=document.getElementById('ssl-table'); tb.innerHTML='';
  rows.forEach(([k,v])=>{
    let disp=v||'—';
    if(k==='Days remaining'&&days!=null){
      const cls=days>30?'bg-ok':days>0?'bg-warn':'bg-err';
      disp=`<span class="bd ${cls}">${days} days</span>`;
    }
    tb.innerHTML+=`<tr><td>${k}</td><td>${disp}</td></tr>`;
  });
  const sans=data.sans||[];
  if(sans.length){
    document.getElementById('sans-card').style.display='block';
    document.getElementById('sans-list').innerHTML=sans.map(s=>`<span class="pill">${s}</span>`).join('');
  }
  document.getElementById('ssl-result').style.display='block';
}
</script>
"""

# ── Page 4: Bulk ──────────────────────────────────────────────────────────────
P_BULK = """
<div class="ph"><h1>📋 Bulk WHOIS Lookup</h1>
<p>Check multiple domains at once — expiry dates and registrar info</p></div>

<div class="disc">
  <div class="dt">⚠️ Educational use only</div>
  <div class="db">Only query domains you own or manage. Bulk querying third-party domains
  may violate WHOIS terms of service.</div>
</div>

<div class="card">
  <div class="ct">Domains (one per line, max 20)</div>
  <textarea id="bulk-in" rows="8" style="width:100%;margin-bottom:.875rem;font-size:12px"
    placeholder="example.com&#10;github.com&#10;google.com"></textarea>
  <div style="display:flex;gap:8px;align-items:center">
    <button class="btn bl" id="bulk-btn" onclick="bulkScan()">▶ Start bulk scan</button>
    <button class="btn bg" onclick="clearBulk()">Clear</button>
    <span id="bulk-status" style="font-size:12px;color:var(--muted)"></span>
  </div>
</div>

<div id="bulk-prog" style="display:none" class="card">
  <div class="ct">Progress</div>
  <div class="bwrap"><div class="bbar" id="bulk-bar"></div></div>
  <div id="bulk-prog-txt" style="font-size:12px;color:var(--muted)">0 / 0</div>
</div>

<div id="bulk-result" style="display:none" class="card">
  <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:.875rem">
    <div class="ct" style="margin:0">Results</div>
    <button class="btn bg" onclick="exportBulk()" style="font-size:12px;padding:6px 14px">⬇ Export CSV</button>
  </div>
  <div style="overflow-x:auto">
    <table class="tbl">
      <thead>
        <tr><th>Domain</th><th>Registrar</th><th>Created</th><th>Expires</th><th>Days left</th><th>Status</th></tr>
      </thead>
      <tbody id="bulk-tbody"></tbody>
    </table>
  </div>
</div>

<div class="wm">
  <div><div class="n">Made by Karanam Shrivasta</div></div>
  <div><a href="https://www.linkedin.com/in/karanam-shrivasta/" target="_blank">LinkedIn</a>
  <a href="https://github.com/mrshrivasta" target="_blank">GitHub</a></div>
</div>

<script>
let bulkData=[];
async function bulkScan(){
  const lines=document.getElementById('bulk-in').value.trim().split('\n')
    .map(l=>l.trim()).filter(Boolean).slice(0,20);
  if(!lines.length){alert('Enter at least one domain.');return;}
  bulkData=[];
  document.getElementById('bulk-tbody').innerHTML='';
  document.getElementById('bulk-result').style.display='none';
  document.getElementById('bulk-prog').style.display='block';
  document.getElementById('bulk-btn').disabled=true;
  let done=0;
  const total=lines.length;
  document.getElementById('bulk-prog-txt').textContent='0 / '+total;

  for(const d of lines){
    document.getElementById('bulk-status').textContent='Querying '+d+'...';
    const r=await fetch('/api/whois?domain='+encodeURIComponent(d));
    const data=await r.json();
    done++;
    const pct=done/total*100;
    document.getElementById('bulk-bar').style.width=pct+'%';
    document.getElementById('bulk-prog-txt').textContent=done+' / '+total;
    bulkData.push({domain:d,...data});
    const days=data.days_left;
    const cls=days==null?'bg-info':days<30?'bg-err':days<90?'bg-warn':'bg-ok';
    const daysHtml=days!=null?`<span class="bd ${cls}">${days}d</span>`:'—';
    document.getElementById('bulk-tbody').innerHTML+=`<tr>
      <td style="font-family:var(--mono);font-weight:600">${d}</td>
      <td style="font-size:12px">${data.registrar||data.error||'—'}</td>
      <td style="font-size:12px;color:var(--muted)">${data.created||'—'}</td>
      <td style="font-size:12px">${data.expires||'—'}</td>
      <td>${daysHtml}</td>
      <td><span class="bd ${data.error?'bg-err':'bg-ok'}">${data.error?'error':'ok'}</span></td>
    </tr>`;
    document.getElementById('bulk-result').style.display='block';
  }
  document.getElementById('bulk-status').textContent='Done — '+total+' domains checked';
  document.getElementById('bulk-btn').disabled=false;
}

function clearBulk(){
  document.getElementById('bulk-in').value='';
  document.getElementById('bulk-tbody').innerHTML='';
  document.getElementById('bulk-result').style.display='none';
  document.getElementById('bulk-prog').style.display='none';
  document.getElementById('bulk-status').textContent='';
}

function exportBulk(){
  const rows=['domain,registrar,created,expires,days_left'];
  bulkData.forEach(r=>rows.push([r.domain,r.registrar||'',r.created||'',r.expires||'',r.days_left||''].join(',')));
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([rows.join('\n')],{type:'text/csv'}));
  a.download='bulk_whois.csv';a.click();
}
</script>
"""

# ── Page 5: About ──────────────────────────────────────────────────────────────
P_ABOUT = """
<div class="ph"><h1>ℹ️ About / Help</h1>
<p>Documentation, feature overview and legal information</p></div>

<div class="card">
  <div class="ct">Features</div>
  <table class="tbl">
    <thead><tr><th>Page</th><th>What it does</th></tr></thead>
    <tbody>
      <tr><td>WHOIS Lookup</td><td>Registrar, creation/expiry dates, name servers, contact emails, raw output</td></tr>
      <tr><td>DNS Records</td><td>A, AAAA, MX, NS, TXT, CNAME, SOA, CAA — filterable, exportable</td></tr>
      <tr><td>SSL / TLS Info</td><td>Certificate subject, issuer, expiry countdown, full SAN list</td></tr>
      <tr><td>Bulk Lookup</td><td>Up to 20 domains at once — expiry table with colour-coded status, CSV export</td></tr>
      <tr><td>About / Help</td><td>Docs, CLI reference, legal disclaimer</td></tr>
    </tbody>
  </table>
</div>

<div class="card">
  <div class="ct">CLI reference</div>
  <pre style="background:#0F172A;border-radius:10px;padding:1rem;font-family:var(--mono);
              font-size:12px;line-height:2;color:#94A3B8;overflow-x:auto">
<span style="color:#4ADE80">python whois_tool.py</span>                              # WHOIS only
<span style="color:#4ADE80">python whois_tool.py</span> <span style="color:#60A5FA">--domain github.com --dns --ssl</span>
<span style="color:#4ADE80">python whois_tool.py</span> <span style="color:#FCD34D">--web</span>   <span style="color:#64748B"># launches web UI on :5000</span>

pip install flask python-whois dnspython requests</pre>
</div>

<div class="card">
  <div class="ct">Legal disclaimer</div>
  <div style="font-size:13px;line-height:1.9;color:var(--muted)">
    <p>This tool is for <strong style="color:var(--text)">educational and legitimate domain management purposes only</strong>.</p>
    <p style="margin-top:.5rem">Unauthorised bulk querying of WHOIS servers may violate their terms of service and laws including
    <strong style="color:var(--text)">CFAA (US)</strong>, <strong style="color:var(--text)">Computer Misuse Act 1990 (UK)</strong>,
    and <strong style="color:var(--text)">IT Act 2000 (India)</strong>.</p>
    <p style="margin-top:.5rem"><strong style="color:var(--text)">Karanam Shrivasta</strong> assumes zero liability for misuse.</p>
  </div>
</div>

<div class="card">
  <div class="ct">Author</div>
  <div style="display:flex;align-items:center;gap:1rem">
    <div style="width:52px;height:52px;border-radius:50%;background:#DBEAFE;
        display:flex;align-items:center;justify-content:center;font-size:18px;font-weight:700;color:#1E40AF">KS</div>
    <div>
      <div style="font-size:15px;font-weight:700">Karanam Shrivasta</div>
      <div style="font-size:12px;color:var(--muted);margin-top:2px">Network Security Educator · Ethical Hacking Researcher</div>
      <div style="margin-top:8px;display:flex;gap:10px">
        <a href="https://www.linkedin.com/in/karanam-shrivasta/" target="_blank"
           style="font-size:13px;color:var(--blue);font-weight:600;text-decoration:none">LinkedIn ↗</a>
        <a href="https://github.com/mrshrivasta" target="_blank"
           style="font-size:13px;color:var(--blue);font-weight:600;text-decoration:none">GitHub ↗</a>
      </div>
    </div>
  </div>
</div>
"""


def web_mode():
    try:
        from flask import Flask, request, jsonify
    except ImportError:
        print("Flask not installed. Run: pip install flask"); sys.exit(1)

    app = Flask(__name__)

    @app.route("/")
    def r_whois(): return shell("WHOIS Lookup", P_WHOIS, 0)

    @app.route("/dns")
    def r_dns(): return shell("DNS Records", P_DNS, 1)

    @app.route("/ssl")
    def r_ssl(): return shell("SSL / TLS Info", P_SSL, 2)

    @app.route("/bulk")
    def r_bulk(): return shell("Bulk Lookup", P_BULK, 3)

    @app.route("/about")
    def r_about(): return shell("About / Help", P_ABOUT, 4)

    @app.route("/api/whois")
    def api_whois():
        return jsonify(do_whois(request.args.get("domain", "")))

    @app.route("/api/dns")
    def api_dns():
        domain = request.args.get("domain", "")
        return jsonify(do_dns(domain))

    @app.route("/api/ssl")
    def api_ssl():
        return jsonify(do_ssl(request.args.get("domain", "")))

    print("\n" + "="*52)
    print("  WHOIS Lookup Tool — Karanam Shrivasta")
    print("  http://localhost:5000/        WHOIS")
    print("  http://localhost:5000/dns     DNS Records")
    print("  http://localhost:5000/ssl     SSL / TLS")
    print("  http://localhost:5000/bulk    Bulk Lookup")
    print("  http://localhost:5000/about   Help")
    print("="*52 + "\n")
    app.run(debug=False, port=5000, threaded=True)


if __name__ == "__main__":
    cli_mode()
