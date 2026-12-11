"""A small offline copy of the OSV database (https://osv.dev), built from OSV's public export files.

    python3 -m depaudit update-db PyPI.zip npm.zip        # files from
    https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip

Dep-Audit itself never goes online. The database keeps only what the audit needs:
the ids, a summary, a severity, and which versions each record affects.
"""
import gzip
import json
import os
import zipfile
from collections import defaultdict

from . import cvss
from .versions import normal_name

ECOSYSTEMS = ("PyPI", "npm")
DEFAULT = os.path.join(os.path.expanduser("~"), ".cache", "dep-audit", "osv.json.gz")
GH_LEVEL = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}


def severity_of(rec, aff=None):
    """critical | high | medium | low | unknown, and the score when one is known."""
    best = None
    for s in (rec.get("severity") or []) + ((aff or {}).get("severity") or []):
        if s.get("type") == "CVSS_V3":
            sc = cvss.base_score(s.get("score", ""))
            if sc is not None and (best is None or sc > best):
                best = sc
    gh = GH_LEVEL.get(str(((aff or {}).get("database_specific") or {}).get("severity") or (rec.get("database_specific") or {}).get("severity") or "").upper())
    if gh:
        return gh, best
    if best is not None:
        return cvss.level(best), best
    return "unknown", None


def compact(rec):
    """Keep what the audit needs from one OSV record. Returns [(ecosystem, name, entry)]."""
    if rec.get("withdrawn"):
        return []
    out = []
    rid = rec["id"]
    malicious = rid.startswith("MAL-")
    for aff in rec.get("affected") or []:
        pkg = aff.get("package") or {}
        eco = pkg.get("ecosystem")
        if eco not in ECOSYSTEMS or not pkg.get("name"):
            continue
        ranges = [r.get("events") or [] for r in aff.get("ranges") or [] if r.get("type") in ("ECOSYSTEM", "SEMVER")]
        versions = aff.get("versions") or []
        sev, score = severity_of(rec, aff)
        fixed = sorted({e["fixed"] for r in ranges for e in r if "fixed" in e})
        out.append((eco, normal_name(pkg["name"], eco), {
            "id": rid, "aliases": sorted(set(rec.get("aliases") or [])),
            "summary": (rec.get("summary") or (rec.get("details") or "").split("\n")[0])[:160], "severity": "critical" if malicious else sev,
            "score": score, "malicious": malicious, "ranges": ranges, "versions": versions, "fixed": fixed}))
    return out


def build(zip_paths, out_path=DEFAULT):
    db = {e: defaultdict(list) for e in ECOSYSTEMS}
    n = 0
    for p in zip_paths:
        with zipfile.ZipFile(p) as z:
            for name in z.namelist():
                if not name.endswith(".json"):
                    continue
                try:
                    rec = json.loads(z.read(name))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    continue
                for eco, pkg, entry in compact(rec):
                    db[eco][pkg].append(entry)
                    n += 1
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with gzip.open(out_path, "wt", encoding="utf-8") as fh:
        json.dump({"source": "OSV export", "files": [os.path.basename(p) for p in zip_paths], "entries": n,
                   "db": {e: dict(v) for e, v in db.items()}}, fh, separators=(",", ":"))
    return n


def load(path=DEFAULT):
    if not os.path.exists(path):
        raise FileNotFoundError(f"No vulnerability database at {path}. Download OSV's export files and run: python3 -m depaudit update-db PyPI.zip npm.zip")
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        return json.load(fh)
