"""Report formats: a self-contained HTML page and plain Markdown."""
import datetime as dt
from html import escape

from .engine import PRIORITIES, TRIAGE, counts, cve_link, plural, reasons
from .safety import CSP

LABEL = {"P1": "Act today", "P2": "This week", "P3": "Scheduled"}
STEPS = ["Confirm the version and whether the asset is exposed.",
         "If it's exploited or exposed, save logs and check for compromise first. Patching can destroy evidence "
         "and doesn't remove an attacker.",
         "Confirm the fix in the vendor advisory, then upgrade or apply the vendor's workaround.",
         "Check the new version, then record what was done."]
LIMITS = ("Versions are matched as written in the stack file. Workarounds and disabled features aren't considered.")


def long_date(iso):
    d = dt.date.fromisoformat(iso)
    return f"{d:%B} {d.day}, {d.year}"


def ticket(item):
    """Plain text for a ticketing system."""
    lines = [f"[{item['priority']}] {item['asset']}: {item['action']}", "",
             f"Client: {item['client']}", f"Product: {item['product']} {item['version']}",
             f"Owner: {item['owner'] or 'Unassigned'}", f"Why: {reasons(item)}"]
    if item["data"]:
        lines.append(f"Data it holds: {item['data']}")
    if item["triage"]:
        lines.append(f"Before patching: {TRIAGE[item['triage']]}")
    lines += ["", "CVEs:"]
    for f in item["cves"][:25]:
        link = f["advisory"] or ""
        lines.append(f"- {f['cve']} (fixed in {f['fix'] or 'see advisory'}) {link}".rstrip())
    if len(item["cves"]) > 25:
        lines.append(f"- and {len(item['cves']) - 25} more")
    return "\n".join(lines)


# ---------- Markdown ----------

def markdown(report, ai_text=None):
    n = counts(report["clients"])
    out = [f"# Threat brief: {long_date(report['date'])}", "",
           f"P1: {n['P1']} | P2: {n['P2']} | P3: {n['P3']} | Needs manual check: {n['check']}", ""]
    if report["gaps"]:
        out += ["**Incomplete. Some checks did not run:**", *[f"- {g}" for g in report["gaps"]], ""]
    if ai_text:
        out += [ai_text, ""]
    for c in report["clients"]:
        out += [f"## {c['name']}", ""]
        if not c["items"]:
            out += ["No confirmed matches in the feeds that were checked.", ""]
        for i in c["items"]:
            out.append(f"### {i['priority']} {i['asset']}")
            out += ["", f"- **Do:** {i['action']}", f"- **Running:** {i['product']} {i['version']}",
                    f"- **Why:** {reasons(i)}"]
            if i["triage"]:
                out.append(f"- **Before patching:** {TRIAGE[i['triage']]}")
            if i["owner"]:
                out.append(f"- **Owner:** {i['owner']}")
            shown = ", ".join(f["cve"] + (" (new)" if f["new"] else "") for f in i["cves"][:8])
            more = f", and {len(i['cves']) - 8} more" if len(i["cves"]) > 8 else ""
            out += [f"- **CVEs:** {shown}{more}", ""]
        if c["unclear"]:
            out += ["### Needs a manual check", ""]
            out += [f"- {u['asset']} ({(u['product'] + ' ' + u['version']).strip()}): "
                    f"{plural(len(u['cves']), 'CVE')} could apply. {u['why']}" for u in c["unclear"]] + [""]
        notes = coverage(c)
        if notes:
            out += ["### Coverage", "", *[f"- {title}: {text}" for title, text in notes], ""]
    out += ["---", footer(report)]
    return "\n".join(out) + "\n"


def coverage(c):
    out = []
    if c["ruled_out"]:
        out.append(("Ruled out", f"{plural(len(c['ruled_out']), 'exploited CVE')} for products in use, because the "
                                 "vendor doesn't list the installed version as affected"))
    if c.get("older"):
        out.append(("Set aside as too old", f"{plural(len(c['older']), 'exploited CVE')} with vague vendor records. The installed "
                    "versions were released at least a year after they were published: "
                    + ", ".join(sorted(f["cve"] for f in c["older"]))))
    if c["not_listed"]:
        out.append(("Nothing found", ", ".join(c["not_listed"])))
    if c["managed"]:
        out.append(("Not checked, patched by the vendor", ", ".join(c["managed"])))
    return out


def footer(report):
    since = f". Firewalls, servers and apps were also checked against every CVE published since {long_date(report['since'])}" \
        if report.get("since") else ""
    return (f"Checked {plural(report['checked'], 'asset')} against CISA's exploited list "
            f"{report['kev_version'] or '(unavailable)'} ({report['kev_count']:,} CVEs){since}. {LIMITS}")


# ---------- HTML ----------

def e(value):
    return escape(str(value if value is not None else ""), quote=True)


def link(url, text):
    if not (url or "").startswith("https://"):
        return e(text)
    return f'<a href="{e(url)}" target="_blank" rel="noopener noreferrer">{e(text)}</a>'


def html(report, ai_text=None):
    n = counts(report["clients"])
    gaps = "".join(f"<li>{e(g)}</li>" for g in report["gaps"])
    options = "".join(f"<option>{e(c['name'])}</option>" for c in report["clients"])
    toggles = "".join(f'<label><input type="checkbox" value="{p}" checked>{p} {LABEL[p]}</label>' for p in PRIORITIES)
    parts = [
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">' + CSP +
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>Threat brief: {e(long_date(report['date']))}</title><style>{CSS}</style></head><body>",
        f"<header><h1>Threat brief</h1><p>{e(long_date(report['date']))}</p></header><main>",
        f'<div class="gap" role="alert"><strong>Incomplete. Some checks did not run.</strong><ul>{gaps}</ul></div>'
        if gaps else "",
        summary(report, n),
        "".join(f"<p class=ai>{e(p)}</p>" for p in (ai_text or "").split("\n\n") if p.strip()),
        '<form class="filters" onsubmit="return false"><label>Client <select id="client"><option value="">All</option>'
        f'{options}</select></label><fieldset><legend>Priority</legend>{toggles}</fieldset>'
        '<label class="search">Find <input id="find" type="search" placeholder="Asset, product, owner or CVE">'
        '</label></form><p id="none" hidden>Nothing matches these filters.</p>',
        "".join(client_html(c) for c in report["clients"]),
        "<section class=notes><h2>How to work an item</h2><ol>",
        "".join(f"<li>{e(s)}</li>" for s in STEPS), "</ol><h2>What the priorities mean</h2><dl>",
        "".join(f"<dt>{p} {LABEL[p]}</dt><dd>{e(text)}</dd>" for p, text in PRIORITIES.items()),
        f"</dl><h2>Limits</h2><p>{e(footer(report))}</p></section></main><script>{JS}</script></body></html>",
    ]
    return "".join(parts)


def summary(report, n):
    head = "".join(f'<th scope="col">{p} <span>{LABEL[p]}</span></th>' for p in PRIORITIES)
    cell = lambda k, v: f'<td class="{k if v else "zero"}">{v}</td>'
    rows = ""
    for c in report["clients"]:
        m = counts([c])
        rows += f'<tr><th scope="row">{e(c["name"])}</th>' + "".join(cell(k, m[k]) for k in (*PRIORITIES, "check")) + "</tr>"
    if len(report["clients"]) > 1:
        rows += '<tr class="total"><th scope="row">All clients</th>' + \
            "".join(cell(k, n[k]) for k in (*PRIORITIES, "check")) + "</tr>"
    return ('<div class="scroll"><table class="summary"><thead><tr><th scope="col">Client</th>'
            f'{head}<th scope="col">Manual check</th></tr></thead><tbody>{rows}</tbody></table></div>')


def client_html(c):
    out = [f'<section class="client" data-client="{e(c["name"])}"><h2>{e(c["name"])}</h2>']
    if c.get("executive"):
        out.append(f'<p class="exec"><a href="executive/{e(c["executive"])}">Executive brief to send</a></p>')
    if not c["items"]:
        out.append("<p>No confirmed matches in the feeds that were checked.</p>")
    out += [item_html(i) for i in c["items"]]
    if c["unclear"]:
        rows = ""
        for u in c["unclear"]:
            cves = ", ".join(link(cve_link(f["cve"]), f["cve"]) for f in u["cves"][:4])
            more = f" and {len(u['cves']) - 4} more" if len(u["cves"]) > 4 else ""
            rows += (f'<tr><th scope="row">{e(u["asset"])}</th><td>{e(u["product"])} {e(u["version"])}</td>'
                     f"<td>{e(u['why'])}</td><td>{cves}{more}</td></tr>")
        out.append('<div class="extra"><h3>Needs a manual check</h3><p>These CVEs are exploited or serious and could apply, but the bot '
                   'can\'t tell from the version.</p><div class="scroll"><table><thead><tr><th scope="col">Asset</th>'
                   '<th scope="col">Product</th><th scope="col">Reason</th><th scope="col">CVEs</th></tr></thead>'
                   f"<tbody>{rows}</tbody></table></div></div>")
    notes = "".join(f"<dt>{e(t)}</dt><dd>{e(x)}</dd>" for t, x in coverage(c))
    if notes:
        out.append(f'<div class="extra"><h3>Coverage</h3><dl>{notes}</dl></div>')
    return "".join(out) + "</section>"


def item_html(i):
    rows = ""
    for f in i["cves"]:
        score = f"{f['cvss']:g}" if f["cvss"] else f["severity"].capitalize()
        epss = "" if f["epss"] is None else f"{f['epss']:.0%}"
        rows += (f'<tr><td class="id">{link(cve_link(f["cve"]), f["cve"])}{" <b>New</b>" if f["new"] else ""}</td>'
                 f"<td>{e(f['title'])}</td><td class=id>{e(f['published'])}</td><td>{e(score)}</td><td>{epss}</td><td class=id>{e(f['listed_on'] or '')}</td>"
                 f'<td class="id">{e(f["cisa_due"] or "")}</td><td class="id">{e(f["fix"] or "See advisory")}</td>'
                 f"<td>{link(f['advisory'], 'Open')}</td></tr>")
    find = " ".join([i["asset"], i["product"], i["version"], i["owner"], *(f["cve"] for f in i["cves"])]).lower()
    meta = [("Running", f"{i['product']} {i['version']}"), ("Owner", i["owner"] or "Unassigned")]
    s = i.get("status")
    if s:
        kinds = {"working": "In progress", "accepted": "Risk accepted", "fixed": "Marked fixed"}
        until = f" until {long_date(s['until'])}" if s["until"] else ""
        meta.append(("Status", f"{kinds[s['kind']]}{until}, {s['name']}" + (f" ({s['again']})" if s["again"] else "")))
    if i["data"]:
        meta.append(("Data it holds", i["data"]))
    if i["exploited_since"]:
        meta.append(("Exploited since", long_date(i["exploited_since"]) + " or earlier"))
    facts = "".join(f"<div><dt>{t}</dt><dd>{e(v)}</dd></div>" for t, v in meta)
    triage = f'<p class="triage"><strong>Before patching:</strong> {e(TRIAGE[i["triage"]])}</p>' if i["triage"] else ""
    new = f' <span class="new">{i["new"]} new</span>' if i["new"] else ""
    return (f'<article class="{i["priority"]}" data-p="{i["priority"]}" data-find="{e(find)}">'
            f'<div class="pr"><b>{i["priority"]}</b><span>{LABEL[i["priority"]]}</span></div><div class="body">'
            f'<h3>{e(i["asset"])}{new}</h3><p class="do">{e(i["action"])}.</p><p>{e(reasons(i))}.</p>{triage}'
            f'<dl class="facts">{facts}</dl><details><summary>{plural(len(i["cves"]), "CVE")}</summary>'
            '<div class="scroll"><table><thead><tr><th scope="col">CVE</th><th scope="col">Issue</th><th scope="col">Published</th>'
            '<th scope="col">Severity</th><th scope="col">EPSS</th><th scope="col">On CISA list</th>'
            '<th scope="col">CISA due date</th><th scope="col">Fixed in</th><th scope="col">Advisory</th></tr></thead>'
            f"<tbody>{rows}</tbody></table></div></details>"
            f'<button type="button" data-ticket="{e(ticket(i))}">Copy as ticket</button></div></article>')


CSS = """
:root{--ink:#1c2430;--soft:#566072;--line:#d5dae1;--bg:#fff;--wash:#f4f6f8;--P1:#b3261e;--P2:#9a5b00;--P3:#4a5668;
--link:#1a56a8;--warn:#fff4e0}
@media (prefers-color-scheme:dark){:root{--ink:#e6e9ee;--soft:#a3adbb;--line:#353d49;--bg:#14181e;--wash:#1c222a;
--P1:#ff8a80;--P2:#f0b35a;--P3:#a9b4c4;--link:#8ab8ff;--warn:#33290f}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 "Segoe UI",system-ui,-apple-system,sans-serif}
header,main{max-width:1120px;margin:0 auto;padding:0 24px}
header{display:flex;align-items:baseline;gap:16px;padding-top:32px}
h1{font-size:28px;line-height:1.2;margin:0}header p{margin:0;color:var(--soft)}
h2{font-size:21px;margin:40px 0 12px}h3{font-size:17px;margin:0}
p{margin:4px 0;max-width:75ch}a{color:var(--link)}
.gap{background:var(--warn);padding:12px 16px;margin:20px 0}.gap ul{margin:4px 0 0;padding-left:20px}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;vertical-align:top;padding:8px 12px 8px 0;border-bottom:1px solid var(--line)}
thead th{color:var(--soft);font-weight:600;white-space:nowrap}
.summary{margin-top:20px;font-size:16px}.summary td{font-weight:600;font-variant-numeric:tabular-nums}
.summary thead span{font-weight:400}.summary .zero{color:var(--soft);font-weight:400}
.summary .P1{color:var(--P1)}.summary .P2{color:var(--P2)}.total th,.total td{border-bottom:0}
.ai{margin:16px 0}.exec{margin:-6px 0 14px}
.filters{display:flex;flex-wrap:wrap;gap:12px 28px;align-items:center;margin-top:24px;font-size:14px}
.filters fieldset{border:0;padding:0;margin:0;display:flex;flex-wrap:wrap;gap:4px 16px}
.filters legend{position:absolute;clip-path:inset(50%);width:1px;height:1px;overflow:hidden}
.filters input[type=checkbox]{margin:0 6px 0 0;accent-color:var(--link)}
select,input[type=search],button{font:inherit;color:inherit;background:var(--bg);border:1px solid var(--soft);
border-radius:4px;padding:5px 10px}
.search{flex:1 1 260px;display:flex;align-items:center;gap:8px}.search input{flex:1;min-width:0}
button{cursor:pointer;font-size:14px;margin-top:12px}button:hover{background:var(--wash)}
:focus-visible{outline:2px solid var(--link);outline-offset:2px}
article{display:grid;grid-template-columns:104px minmax(0,1fr);border-top:1px solid var(--line);padding:18px 0}
.pr b{display:block;font-size:21px;line-height:1.2}.pr span{font-size:14px}
.P1 .pr{color:var(--P1)}.P2 .pr{color:var(--P2)}.P3 .pr{color:var(--P3)}
.do{font-weight:600}.new{color:var(--P1);font-size:14px;font-weight:600;margin-left:6px}.id{white-space:nowrap}
.triage{background:var(--wash);padding:8px 12px;margin:10px 0}
.facts{display:flex;flex-wrap:wrap;gap:4px 32px;margin:10px 0;font-size:14px}.facts div{display:flex;gap:8px}
dt{color:var(--soft)}dd{margin:0}
summary{cursor:pointer;color:var(--link);font-size:14px}details[open] summary{margin-bottom:6px}
.extra{border-top:1px solid var(--line);padding:18px 0}.extra dl,.notes dl{margin:8px 0}
.extra dd,.notes dd{margin:0 0 10px;max-width:90ch}
.notes{border-top:1px solid var(--line);margin:40px 0 64px;font-size:14px}.notes h2{font-size:16px;margin:24px 0 6px}
.notes ol{padding-left:20px;margin:0}[hidden]{display:none!important}
@media (max-width:640px){.summary thead span{display:none}header,main{padding-left:16px;padding-right:16px}article{grid-template-columns:1fr;gap:6px}
.pr{display:flex;gap:8px;align-items:baseline}}
@media print{.filters,button,.exec{display:none}article{break-inside:avoid}body{font-size:12px}}
"""

JS = """
const $=s=>[...document.querySelectorAll(s)];
function apply(){
  const who=document.getElementById('client').value, text=document.getElementById('find').value.trim().toLowerCase();
  const on=$('.filters input[type=checkbox]:checked').map(x=>x.value); let any=false;
  $('.client').forEach(s=>{
    const mine=!who||s.dataset.client===who; let shown=0;
    s.querySelectorAll('article').forEach(a=>{
      a.hidden=!(on.includes(a.dataset.p)&&a.dataset.find.includes(text)); if(!a.hidden)shown++;});
    const filtered=text||on.length<3;
    s.querySelectorAll('.extra').forEach(x=>x.hidden=!!filtered);
    s.hidden=!mine||(!!filtered&&!shown); if(!s.hidden)any=true;});
  document.getElementById('none').hidden=any;
}
document.querySelector('.filters').addEventListener('input',apply);
$('button[data-ticket]').forEach(b=>b.addEventListener('click',async()=>{
  const text=b.dataset.ticket; let ok=true;
  try{await navigator.clipboard.writeText(text);}catch(err){
    const t=document.createElement('textarea');t.value=text;document.body.append(t);t.select();
    ok=document.execCommand('copy');t.remove();b.focus();}
  b.textContent=ok?'Copied':'Copy failed';setTimeout(()=>b.textContent='Copy as ticket',2000);}));
addEventListener('beforeprint',()=>$('details').forEach(d=>d.open=true));
"""
