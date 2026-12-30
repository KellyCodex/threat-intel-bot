"""Executive brief: a short PDF and email for each client. Page 1 is the business risk, page 2 the systems.

The CISO checks both, edits them, and sends the email with the page attached. It's a
briefing: it leads with the risk to the business, shows what's at stake, and asks for
nothing. It covers a single client, and leaves out CVE numbers and versions. It describes exposure only,
because a version check can't show whether anyone got in.
"""
import re

from . import impact, safety, status
from .engine import by_system, counts
from .report import e, long_date

MAX_ITEMS = 5
WORDS = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"]
LEVELS = ["Low", "Moderate", "High"]
ASSESSING = ("We are still assessing the possible security incident and have not determined if this is a breach "
             "condition yet.")
RESPONSE = ("We are doing everything possible right now to isolate the possible attacker and shield the company from "
            "further possible impact.")
MORE = "More to come when we have more information."
PLANS = ["We are following our incident recovery plan, with the response team on a conference bridge.",
         "If we have to take systems down, we will use our business continuity plan to keep critical work going."]


def number(n):
    return WORDS[n] if n < 10 else str(n)


def systems(n):
    return f"{number(n)} system{'' if n == 1 else 's'}"


def cap(text):
    text = text.strip().rstrip(".")
    return text[:1].upper() + text[1:]


def rating(n, gaps):
    """High: at least one P1. Moderate: at least one P2. Low: neither, and every check ran."""
    if n["P1"]:
        return "High"
    if n["P2"]:
        return "Moderate"
    return "Not rated" if gaps else "Low"


def handling(urgent):
    """What we're doing about it, with the status the team has set in Slack when there is one."""
    if not urgent:
        return ""
    active = sum(i["status"]["kind"] in ("working", "fixed") for i in urgent if status.quiet(i))
    if not active:
        return f"{RESPONSE} {MORE}"
    total = len(urgent)
    which = "it" if total == 1 else f"all {number(total)}" if active == total else f"{number(active)} of the {number(total)}"
    return f"{RESPONSE} Work is under way on {which}. {MORE}"


def build(client, gaps, day):
    """Returns the content as plain data."""
    client = {**client, "items": by_system(client["items"])}
    n = counts([client])
    urgent = [i for i in client["items"] if i["priority"] == "P1"]
    total = len(urgent)
    level = rating(n, gaps)
    if urgent:
        headline = f"{cap(impact.at_risk(urgent))} are at risk"
        holding = sum(bool(i["data"].strip()) and not impact.holds_nothing(i) for i in urgent)
        customers = sum(impact.affects_customers(i) is True for i in urgent)
        facts = [f"{cap(systems(total))} we rely on {'has' if total == 1 else 'have'} security flaws that attackers are using "
                 "against companies right now."]
        if total == 1:
            facts += ["It holds sensitive or internal information."] if holding else []
            facts += ["Customers depend on it."] if customers else []
        else:
            facts += [f"{cap(number(holding))} hold{'s' if holding == 1 else ''} sensitive or internal information."] \
                if holding else []
            facts += [f"Customers depend on {number(customers)}."] if customers else []
        facts.append(ASSESSING)
        lead = " ".join(facts)
    elif level == "Not rated":
        headline, lead = "Nothing urgent found, but the check was incomplete", "We'll have a full picture once it runs again."
    else:
        headline, lead = "No urgent risk to the business", "None of our recorded systems matched a flaw we'd treat as urgent."
    also = []
    if n["P2"]:
        also.append(f"{systems(n['P2'])} to update this week")
    if n["P3"]:
        also.append(f"{systems(n['P3'])} to update during normal maintenance")
    if n["check"]:
        also.append(f"{systems(n['check'])} we're still confirming")
    notes = [f"Also on our list: {impact.join(also)}."] if also else []
    if gaps:
        notes.append("Part of this check couldn't run, so this may change.")
    return {"level": level, "headline": headline, "lead": lead, "urgent": urgent, "notes": " ".join(notes),
            "handling": handling(urgent), "plans": PLANS if urgent else [],
            "fines": impact.fines(urgent, day) if urgent else [], "teams": impact.by_team(urgent, day) if urgent else []}


def filename(name, used):
    base = re.sub(r"[^\w]+", "-", name.lower()).strip("-") or "client"
    out, n = base, 2
    while out in used:
        out, n = f"{base}-{n}", n + 1
    used.add(out)
    return out + ".html"


def mark(value):
    """A filled dot for yes, a dash for no, and a question mark when the stack file doesn't say."""
    text, sign, kind = {True: ("Yes", "", "yes"), None: ("Not recorded", "?", "ask")}.get(value, ("No", "\u2013", "no"))
    return f'<td class="mark"><span class="{kind}" role="img" aria-label="{text}">{sign}</span></td>'


def matrix(urgent):
    rows = ""
    for i in urgent[:MAX_ITEMS]:
        holds = None if not i["data"].strip() else not impact.holds_nothing(i)
        stake = ["Information: " + (cap(i["data"]) or "Not recorded")]
        if i["if_down"]:
            stake.append("If it's down: " + i["if_down"].strip().rstrip("."))
        use = f"<small>{e(cap(i['used_for']))}</small>" if i["used_for"] else ""
        rows += (f'<tr><th scope="row">{e(i["asset"])}{use}</th><td>{"<br>".join(e(x) for x in stake)}</td>'
                 + mark(i["internet_facing"] if i["exposure_known"] else None) + mark(i["ransomware"]) + mark(holds)
                 + mark(impact.affects_customers(i)) + "</tr>")
    more = len(urgent) - MAX_ITEMS
    extra = f"<p>And {systems(more)} more in the technical report.</p>" if more > 0 else ""
    return ('<div class="scroll"><table><thead><tr><th scope="col">System</th><th scope="col">What\'s at stake</th>'
            '<th scope="col" class="mark">Reachable online</th><th scope="col" class="mark">Ransomware use</th>'
            '<th scope="col" class="mark">Holds data</th><th scope="col" class="mark">Affects customers</th></tr>'
            f"</thead><tbody>{rows}</tbody></table></div><p class=key><span class=yes></span> Yes &nbsp; \u2013 No &nbsp; <b>?</b> Not recorded</p>{extra}")


def costs(rows):
    if not rows:
        return ""
    body = "".join(f'<tr><th scope="row">{e(rule)}</th><td>{e(cost)}</td><td>{e(when)}</td></tr>' for rule, cost, when in rows)
    return ("<h2>Possible fines and damages if information was taken</h2>"
            '<div class="scroll"><table class="costs"><thead><tr><th scope="col">Who it covers</th><th scope="col">Possible cost</th>'
            f'<th scope="col">Time to report</th></tr></thead><tbody>{body}</tbody></table></div>'
            "<p class=key>Legal limits, not an estimate for this event. Which ones apply is for legal counsel to decide.</p>")


def email(s):
    bullets = "".join(f"<li><strong>{e(i['asset'])}:</strong> "
                      f"{e(cap(i['if_down'] or i['used_for'] or i['data']) or 'Impact not recorded')}</li>"
                      for i in s["urgent"][:MAX_ITEMS])
    return (f"<p>Hi all,</p><p>{e(s['headline'])}. {e(s['lead'])}</p>"
            + (f"<p>What we could lose if they go down:</p><ul>{bullets}</ul>" if bullets else "")
            + (f"<p>{e(s['handling'])}</p><p>{e(' '.join(s['plans']))}</p>" if s["handling"] else "")
            + "<p class=bridge hidden></p><p class=next hidden></p><p>The attached page has the details.</p><p class=from hidden></p>")


def html(client, report):
    s = build(client, report["gaps"], report["date"])
    scale = "".join(f'<li{" class=on aria-current=true" if x == s["level"] else ""}>{x}</li>' for x in LEVELS)
    if s["level"] == "Not rated":
        scale = "<li class=on>Not rated</li>"
    teams = "".join(f"<div><dt>{e(team)}</dt><dd>{e(risk)}</dd></div>" for team, risk in s["teams"])
    notes = f"<p class=notes>{e(s['notes'])}</p>" if s["notes"] else ""
    subject = f"Security risk brief: {s['headline'][:1].lower() + s['headline'][1:]}"
    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">' + safety.CSP +
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>Security risk brief: {e(client['name'])}</title><style>{CSS}</style></head><body>"
        '<aside><p><strong>Draft.</strong> Click any text to edit it. Save the page as a PDF, then attach it to the '
        "email below. It names sensitive data next to known weaknesses, so limit who gets it.</p>"
        + ("<p><strong>Before you send it,</strong> make sure what it says about your response is true today, and have legal check "
           "the costs.</p>" if s["urgent"] else "") +
        '<label>From <input id="from" placeholder="Name, title"></label> '
        '<label>Next update <input id="next" placeholder="Tomorrow at 9am"></label> '
        '<label>Bridge <input id="bridge" placeholder="Link or phone number"></label> '
        '<button type="button" onclick="print()">Save as PDF</button></aside>'
        f'<main><header class="{s["level"].split()[0].lower()}"><div><p>Security risk brief</p>'
        f"<h1>{e(client['name'])}</h1><p>{e(long_date(report['date']))}<span class=from hidden></span></p></div>"
        f'<div class="level"><p>Risk level</p><ol>{scale}</ol></div></header><div class="page" contenteditable="true">'
        f'<h2 class="lead">{e(s["headline"])}</h2><p class="sub">{e(s["lead"])}</p>'
        + '<div class="status">' + (f"<p><strong>{e(s['handling'])}</strong></p>" if s["handling"] else "")
        + (f"<p>{e(' '.join(s['plans']))}</p>" if s["plans"] else "")
        + f"<p class=bridge hidden></p><p class=next hidden></p>{'' if s['urgent'] else notes}</div>"
        + (f"<h2>What it means for the business</h2><dl>{teams}</dl>" if teams else "")
        + (f'<section class="details">{costs(s["fines"])}<h2>Systems involved</h2>{matrix(s["urgent"])}{notes}</section>' if s["urgent"] else "")
        + "</div></main>"
        '<section class="email"><h2>Email to send with it</h2>'
        '<p><button type="button" data-copy="subject">Copy subject</button> '
        '<button type="button" data-copy="body">Copy email</button></p>'
        f'<p id="subject" contenteditable="true">{e(subject)}</p>'
        f'<div id="body" contenteditable="true">{email(s)}</div></section>'
        f"<script>{JS}</script></body></html>")


CSS = """
:root{--ink:#1b2533;--soft:#5a6677;--line:#d3d9e1;--band:#13233a;--hot:#b8291f}
*{box-sizing:border-box}
body{margin:0;background:#e6eaef;color:var(--ink);font:15px/1.45 "Segoe UI",system-ui,-apple-system,sans-serif;
-webkit-print-color-adjust:exact;print-color-adjust:exact}
aside,.email{max-width:880px;margin:0 auto;padding:16px 24px;font-size:14px}aside p{margin:0 0 10px}
input,button{font:inherit;color:inherit;background:#fff;border:1px solid var(--soft);border-radius:4px;padding:5px 10px}
input{width:190px;margin-right:12px}button{cursor:pointer}button:hover{background:#f1f4f7}
:focus-visible{outline:2px solid #1a56a8;outline-offset:2px}
main{max-width:880px;margin:0 auto;background:#fff}
header{background:var(--band);color:#fff;padding:26px 40px;display:flex;flex-wrap:wrap;gap:16px 40px;
justify-content:space-between;align-items:flex-end}
header p{margin:0;color:#c3cede;font-size:14px}h1{font:600 27px/1.2 Georgia,"Times New Roman",serif;margin:2px 0 4px}
.level ol{list-style:none;display:flex;gap:4px;margin:6px 0 0;padding:0}
.level li{min-width:86px;text-align:center;padding:6px 10px;background:#25374f;color:#9fb0c6;font-size:14px}
.level .on{color:#fff;font-weight:700;background:#5a6677}.high .on{background:var(--hot)}
.moderate .on{background:#a35f00}.low .on{background:#2c7048}
.page{padding:30px 40px 34px}.page:focus{outline:none}
.lead{font:600 27px/1.2 Georgia,"Times New Roman",serif;margin:0 0 8px;max-width:26em;text-wrap:balance}
.sub{font-size:17px;margin:0 0 20px;max-width:46em}
h2{font-size:17px;margin:26px 0 10px}p{margin:0 0 8px}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;min-width:680px;font-size:14px}
th,td{text-align:left;vertical-align:top;padding:11px 14px 11px 0;border-bottom:1px solid var(--line)}
thead th{color:var(--soft);font-weight:600;font-size:13px;line-height:1.25;vertical-align:bottom;
border-bottom:2px solid var(--ink)}
tbody th{width:23%;font-size:15px}small{display:block;font-weight:400;font-size:13px;color:var(--soft)}
.mark{width:84px;text-align:center;padding-right:0}tbody .mark{vertical-align:middle}
.mark span{display:inline-block;min-width:16px}.yes{width:16px;height:16px;border-radius:50%;background:var(--hot)}
.costs{min-width:560px}.costs tbody th{width:25%;font-size:14px}.costs td:last-child{width:22%}
.key{font-size:13px;color:var(--soft);margin:8px 0 0}.key .yes{display:inline-block;width:11px;height:11px}
.no{color:var(--soft)}.ask{font-weight:700}
dl{display:grid;grid-template-columns:repeat(3,1fr);gap:14px 28px;margin:0;font-size:14px}dt{font-weight:700}dd{margin:0}
.status{border-left:4px solid var(--band);background:#f1f4f7;padding:12px 16px}.status p{margin:0 0 6px}.status p:last-child{margin:0}
.notes{margin-top:16px}
.email{background:#fff;margin:24px auto 48px;padding:20px 40px 28px;font-size:15px}.email h2{margin:0 0 10px}
#subject{font-weight:700}ul{margin:0 0 12px;padding-left:20px}[hidden]{display:none!important}
@media (max-width:640px){header,.page,.email{padding-left:18px;padding-right:18px}dl{grid-template-columns:1fr}
.lead,h1{font-size:23px}}
@page{size:letter;margin:.4in 0}@page:first{margin-top:0}
@media print{aside,.email{display:none}body{background:#fff}main{max-width:none}header{padding:20px .6in}.page{padding:20px .6in 0}
table{font-size:13px}th,td{padding-top:8px;padding-bottom:8px}.mark{width:74px}thead th{font-size:12px}tbody th{width:20%}.key{margin-top:4px}dl{gap:10px 24px}h2{margin:18px 0 8px}.status{padding:9px 14px}.details{break-before:page}.details h2:first-child{margin-top:0}
.lead{font-size:24px}.sub{font-size:15px;margin-bottom:12px}dl{font-size:13px}
tr,dl div{break-inside:avoid}}
"""

# "From" and "Next update" appear in the page and the email only once they're filled in.
JS = """
const fill=(id,write)=>{const box=document.getElementById(id);
  const show=()=>document.querySelectorAll('.'+id).forEach(x=>{x.hidden=!box.value.trim();
    x.textContent=write(box.value.trim(),x);});
  try{if(id==='from')box.value=localStorage.getItem('threatbot-from')||'';}catch(err){}
  box.addEventListener('input',()=>{show();try{if(id==='from')localStorage.setItem('threatbot-from',box.value);}catch(err){}});
  show();};
fill('from',(v,x)=>x.tagName==='SPAN'?', from '+v:v);
fill('next',v=>'Next update: '+v);
fill('bridge',v=>'Conference bridge: '+v);
document.querySelectorAll('[data-copy]').forEach(b=>b.addEventListener('click',()=>{
  const label=b.textContent, s=getSelection(), box=document.getElementById(b.dataset.copy).cloneNode(true);
  box.querySelectorAll('[hidden]').forEach(x=>x.remove());box.removeAttribute('contenteditable');
  box.style.cssText='position:absolute;left:-9999px';document.body.append(box);
  const set=ev=>{ev.preventDefault();ev.clipboardData.setData('text/plain',box.innerText);
    if(b.dataset.copy==='body')ev.clipboardData.setData('text/html',box.innerHTML);};
  const r=document.createRange();r.selectNodeContents(box);s.removeAllRanges();s.addRange(r);
  document.addEventListener('copy',set,{once:true});
  const ok=document.execCommand('copy');document.removeEventListener('copy',set);s.removeAllRanges();box.remove();
  b.textContent=ok?'Copied':'Copy failed';setTimeout(()=>b.textContent=label,2000);}));
"""
