"""Match dependencies against the offline OSV copy."""
from dataclasses import dataclass, field

from .versions import in_range, normal_name, parse

RANK = {"critical": 0, "high": 1, "medium": 2, "unknown": 3, "low": 4}


@dataclass
class Finding:
    ecosystem: str
    name: str
    version: str
    files: list
    severity: str                 # high | medium | low (for the alert)
    level: str                    # critical | high | medium | low | unknown (from the advisory)
    malicious: bool = False
    vulns: list = field(default_factory=list)    # [(id, aliases, level, summary)]
    fix: str = ""                 # lowest version that fixes every advisory found, when known
    dev: bool = False
    unreadable: int = 0           # advisories whose ranges could not be read


def affected(entry, version, eco):
    """True, False, or None when the advisory's ranges cannot be read."""
    key = parse(version, eco)
    if key is None:
        return None
    if entry["versions"]:
        listed = {parse(v, eco) for v in entry["versions"]} - {None}
        if key in listed:
            return True
    res = [in_range(version, r, eco) for r in entry["ranges"]]
    if True in res:
        return True
    if None in res:
        return None
    return False


def _merge(entries):
    """GHSA and PYSEC records often describe the same flaw; join records that share an id or alias."""
    groups = []
    for e in entries:
        ids = {e["id"], *e["aliases"]}
        hit = [g for g in groups if g["ids"] & ids]
        for g in hit:
            groups.remove(g)
        g = {"ids": ids.union(*(h["ids"] for h in hit)), "entries": [e] + [x for h in hit for x in h["entries"]]}
        groups.append(g)
    out = []
    for g in groups:
        es = sorted(g["entries"], key=lambda e: (not e["id"].startswith("GHSA"), e["id"]))
        level = min((e["severity"] for e in es), key=lambda s: RANK.get(s, 3))
        out.append({"id": es[0]["id"], "aliases": sorted(g["ids"] - {es[0]["id"]}), "level": level,
                    "summary": next((e["summary"] for e in es if e["summary"]), ""), "fixed": sorted({f for e in es for f in e["fixed"]}),
                    "malicious": any(e["malicious"] for e in es)})
    return out


def lowest_fix(version, hits, eco):
    """The lowest fixed version, above the one in use, that none of the matching advisories affects."""
    cur = parse(version, eco)
    cands = sorted({(k, f) for e in hits for f in e["fixed"] if (k := parse(f, eco)) is not None and k > cur})
    for _, f in cands:
        if not any(affected(e, f, eco) for e in hits):
            return f
    return ""


def alert_severity(level, malicious):
    if malicious:
        return "high"
    return {"critical": "high", "high": "high", "medium": "medium", "low": "low"}.get(level, "medium")


def run(deps, db):
    pinned = {}
    for d in deps:
        if not d.version:
            continue
        key = (d.ecosystem, normal_name(d.name, d.ecosystem), d.version)
        cur = pinned.setdefault(key, {"files": set(), "dev": True, "name": d.name})
        cur["files"].add(d.file)
        cur["dev"] &= d.dev
    out = []
    for (eco, name, version), info in sorted(pinned.items()):
        entries = db["db"].get(eco, {}).get(name, [])
        hits, unreadable = [], 0
        for e in entries:
            a = affected(e, version, eco)
            if a:
                hits.append(e)
            elif a is None and parse(version, eco) is not None:
                unreadable += 1
        if not hits and not unreadable:
            continue
        vulns = _merge(hits)
        mal = any(v["malicious"] for v in vulns)
        if vulns:
            level = min((v["level"] for v in vulns), key=lambda s: RANK.get(s, 3))
            out.append(Finding(eco, info["name"], version, sorted(info["files"]), alert_severity(level, mal), "critical" if mal else level,
                               malicious=mal, vulns=[(v["id"], v["aliases"], v["level"], v["summary"]) for v in vulns],
                               fix="" if mal else lowest_fix(version, hits, eco), dev=info["dev"], unreadable=unreadable))
        else:
            out.append(Finding(eco, info["name"], version, sorted(info["files"]), "low", "unknown", dev=info["dev"], unreadable=unreadable))
    out.sort(key=lambda f: ({"high": 0, "medium": 1, "low": 2}[f.severity], not f.malicious, RANK.get(f.level, 3), f.name))
    return out


def unpinned(deps):
    return [d for d in deps if not d.version]
