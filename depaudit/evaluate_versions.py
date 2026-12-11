"""Check Dep-Audit's version logic against OSV's own answers.

Most OSV records list, next to their version ranges, every published version they
affect. For each record, every version of that package seen anywhere in the export is
checked: the range logic should say 'affected' exactly for the listed ones.
Records whose id hashes to 0 mod 10 were the dev set; the rest are held out.

It also checks the CVSS calculator: for GitHub advisories with one CVSS 3.x vector,
the level from the computed score should match the level GitHub gives.
"""
import json
import sys
import zipfile
import zlib
from collections import Counter, defaultdict

from . import cvss, osvdb
from .versions import in_range, normal_name, parse


def run(zip_paths, split="dev"):
    want_dev = split == "dev"
    recs = []
    universe = defaultdict(set)
    cv = Counter()
    cv_bad = []
    for p in zip_paths:
        with zipfile.ZipFile(p) as z:
            for name in z.namelist():
                rec = json.loads(z.read(name))
                if rec.get("id", "").startswith("MAL-"):
                    continue
                dev = zlib.crc32(rec["id"].encode()) % 10 == 0
                for aff in rec.get("affected") or []:
                    pkg = aff.get("package") or {}
                    eco = pkg.get("ecosystem")
                    if eco not in osvdb.ECOSYSTEMS:
                        continue
                    key = (eco, normal_name(pkg.get("name", ""), eco))
                    if not any(r.get("type") == "GIT" for r in aff.get("ranges") or []):
                        universe[key].update(aff.get("versions") or [])     # GIT ranges list tag names, not releases
                    ranges = [r["events"] for r in aff.get("ranges") or [] if r.get("type") in ("ECOSYSTEM", "SEMVER")]
                    has_git = any(r.get("type") == "GIT" for r in aff.get("ranges") or [])
                    if dev == want_dev and ranges and aff.get("versions") and not has_git and not rec.get("withdrawn"):
                        recs.append((rec["id"], eco, key, ranges, set(aff["versions"])))
                if dev == want_dev and rec["id"].startswith("GHSA-"):
                    v3 = [s["score"] for s in rec.get("severity") or [] if s.get("type") == "CVSS_V3"]
                    gh = osvdb.GH_LEVEL.get(str((rec.get("database_specific") or {}).get("severity") or "").upper())
                    if len(v3) == 1 and gh and not any(s.get("type") == "CVSS_V4" for s in rec.get("severity") or []):
                        lv = cvss.level(cvss.base_score(v3[0]))
                        cv["checked"] += 1
                        cv["agree"] += lv == gh
                        if lv != gh and len(cv_bad) < 5:
                            cv_bad.append((rec["id"], v3[0], lv, gh))
    checks = agree = unparsable = 0
    by_eco = Counter()
    bad = []
    missed = []
    direction = Counter()
    for rid, eco, key, ranges, listed in recs:
        listed_keys = {parse(x, eco) for x in listed} - {None}
        seen = set()
        for v in universe[key]:
            k = parse(v, eco)
            if k in seen:
                continue          # "4.1" and "4.1.0" are the same version
            seen.add(k)
            if parse(v, eco) is None:
                unparsable += 1
                continue
            res = [in_range(v, r, eco) for r in ranges]
            exp = k in listed_keys
            if True not in res and None in res:
                direction["record's range cannot be read"] += 1
                continue
            got = True in res
            checks += 1
            by_eco[eco] += 1
            if got == exp:
                agree += 1
            else:
                direction["said affected, not in OSV's list" if got else "said safe, but in OSV's list"] += 1
            if got != exp and len(bad) < 8:
                bad.append((rid, key[1], v, "said affected" if got else "said safe"))
            if exp and not got and len(missed) < 80:
                missed.append((rid, key[1], v, ranges))
    return {"split": split, "records": len(recs), "version_checks": checks, "agree": agree, "by_ecosystem": dict(by_eco),
            "versions_not_parsable": unparsable, "disagreements": dict(direction), "first_disagreements": bad, "said_safe_cases": missed,
            "cvss_levels_checked": cv["checked"], "cvss_levels_agree": cv["agree"], "cvss_first_disagreements": cv_bad}


if __name__ == "__main__":
    print(json.dumps(run(sys.argv[2:], sys.argv[1]), indent=1))
