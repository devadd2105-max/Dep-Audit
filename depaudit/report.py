"""Text, Markdown, JSON, HTML and shared-alert reports."""
import html
import json
from collections import Counter

from . import alerts


def _ids(f, n=3):
    ids = [v[0] for v in f.vulns]
    return ", ".join(ids[:n]) + (f" and {len(ids) - n} more" if len(ids) > n else "")


def title(f):
    if f.malicious:
        return f"{f.name} {f.version} is a known malicious package"
    if not f.vulns:
        return f"{f.name} {f.version}: {f.unreadable} advisories could not be checked"
    return f"{f.name} {f.version} has {len(f.vulns)} known {'flaw' if len(f.vulns) == 1 else 'flaws'} ({f.level})"


def next_step(f):
    if f.malicious:
        return f"Remove {f.name} now, then treat any machine that installed it as compromised: rotate its secrets and check it."
    if not f.vulns:
        return "Read those advisories by hand; their version ranges are written in a form Dep-Audit cannot read."
    if f.fix:
        return f"Upgrade {f.name} to {f.fix} or later."
    return f"No fixed version is listed for every advisory. Check whether {f.name} is used in a way that exposes it, or replace it."


def summary(fs, scope):
    c = Counter(f.severity for f in fs)
    return {"scope": scope, "high": c["high"], "medium": c["medium"], "low": c["low"], "malicious": sum(f.malicious for f in fs)}


def text(fs, scope, unpinned=()):
    s = summary(fs, scope)
    out = [f"Dep-Audit: {s['high']} high, {s['medium']} medium, {s['low']} low ({scope})", ""]
    for f in fs:
        out.append(f"[{f.severity.upper():6}] {title(f)}{'  (dev only)' if f.dev else ''}")
        out.append(f"         {f.ecosystem} in {', '.join(f.files)}. {_ids(f)}" if f.vulns else f"         {f.ecosystem} in {', '.join(f.files)}")
        if f.vulns:
            out.append(f"         e.g. {f.vulns[0][3]}")
        out.append(f"         -> {next_step(f)}")
    if not fs:
        out.append("No known flaws in the pinned versions.")
    if unpinned:
        out += ["", f"{len(unpinned)} dependencies have only a range or a download link, so the installed version is unknown "
                f"(add a lock file to check them): " + ", ".join(sorted({d.name for d in unpinned})[:12]) + (" ..." if len(unpinned) > 12 else "")]
    return "\n".join(out) + "\n"


def markdown(fs, scope, unpinned=()):
    s = summary(fs, scope)
    out = ["# Dep-Audit report", "", f"{scope}: **{s['high']} high**, {s['medium']} medium, {s['low']} low.", "",
           "| Severity | Package | Version | Advisories | Fix |", "|---|---|---|---|---|"]
    for f in fs:
        out.append(f"| {f.severity} | {f.name} ({f.ecosystem}){' dev' if f.dev else ''} | {f.version} | "
                   f"{'MALICIOUS. ' if f.malicious else ''}{_ids(f)} | {f.fix or '-'} |")
    if unpinned:
        out += ["", f"{len(unpinned)} dependencies are given only as a range or a download link and were not checked."]
    return "\n".join(out) + "\n"


def as_json(fs, scope, unpinned=()):
    return json.dumps({"tool": "dep-audit", "summary": summary(fs, scope), "unpinned": len(unpinned),
                       "findings": [{"ecosystem": f.ecosystem, "package": f.name, "version": f.version, "files": f.files,
                                     "severity": f.severity, "level": f.level, "malicious": f.malicious, "dev_only": f.dev,
                                     "fix": f.fix, "advisories": [{"id": i, "aliases": a, "level": l, "summary": s} for i, a, l, s in f.vulns]}
                                    for f in fs]}, indent=1)


def as_alerts(fs, host=""):
    return alerts.dumps([alerts.make("dep-audit", "dependencies", f.severity, title(f), technique="T1195.001" if f.malicious else "",
                                     host=host, entity=f"{f.ecosystem}:{f.name}@{f.version}",
                                     evidence=f"in {', '.join(f.files)}; {_ids(f, 5)}", next_step=next_step(f)) for f in fs])


def as_html(fs, scope, unpinned=()):
    s = summary(fs, scope)
    rows = "".join(f"<tr class='{f.severity}'><td>{f.severity}</td><td>{html.escape(f.name)} {html.escape(f.version)}<br><small>{f.ecosystem}"
                   f"{' dev' if f.dev else ''}, {html.escape(', '.join(f.files))}</small></td><td>{'<b>MALICIOUS</b> ' if f.malicious else ''}"
                   f"{html.escape(_ids(f, 6))}<br><small>{html.escape(f.vulns[0][3] if f.vulns else '')}</small></td>"
                   f"<td>{html.escape(next_step(f))}</td></tr>" for f in fs)
    return f"""<!doctype html><meta charset="utf-8"><title>Dep-Audit report</title>
<style>body{{background:#0b1220;color:#dbe7ff;font:14px ui-monospace,Menlo,monospace;padding:24px}}h1{{color:#ffd166}}
table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid #22304d;padding:6px;text-align:left;vertical-align:top}}
th{{color:#7fb3ff}}small{{color:#8899bb}}.high td:first-child{{color:#ff6b6b}}.medium td:first-child{{color:#ffd166}}.low td:first-child{{color:#8899bb}}</style>
<h1>$ dep-audit</h1><p>{html.escape(scope)}: {s['high']} high, {s['medium']} medium, {s['low']} low. {len(unpinned)} given only as a range or a link, not checked.</p>
<table><tr><th>Severity</th><th>Package</th><th>Advisories</th><th>What to do</th></tr>{rows}</table>"""


FORMATS = {"text": text, "md": markdown, "json": as_json, "html": as_html}
