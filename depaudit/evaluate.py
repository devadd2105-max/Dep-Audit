"""Score the whole scan on practice projects (see simulate.py for what this does and does not test).
Seeds 1-10 were used while writing the readers; 101-200 are held out."""
import json
import sys
import tempfile
from collections import Counter

from . import audit, manifests, simulate
from .versions import normal_name

DEV = range(1, 11)
HELD_OUT = range(101, 201)


def run(db, seeds):
    found, total, fa, by_fmt, fmt_total = 0, 0, 0, Counter(), Counter()
    for s in seeds:
        with tempfile.TemporaryDirectory() as d:
            truth = simulate.make_project(d, s, db)
            deps, files, problems = manifests.find(d)
        flagged = {(f.ecosystem, normal_name(f.name, f.ecosystem), parse_v(f.version)) for f in audit.run(deps, db) if f.vulns}
        for fmt, eco, n, v in truth["bad"]:
            k = (eco, normal_name(n, eco), parse_v(v))
            total += 1
            fmt_total[fmt] += 1
            if k in flagged:
                found += 1
                by_fmt[fmt] += 1
        good = {(eco, normal_name(n, eco), parse_v(v)) for _, eco, n, v in truth["good"]}
        fa += len(good & flagged)
    return {"projects": len(seeds), "bad_pins_found": f"{found}/{total}", "by_format": {f: f"{by_fmt[f]}/{fmt_total[f]}" for f in simulate.FORMATS},
            "safe_pins_flagged": fa}


def parse_v(v):
    return v.lstrip("v=").strip()


if __name__ == "__main__":
    from . import osvdb
    db = osvdb.load(sys.argv[2] if len(sys.argv) > 2 else osvdb.DEFAULT)
    print(json.dumps(run(db, DEV if (sys.argv[1:] or ["dev"])[0] == "dev" else HELD_OUT), indent=1))
