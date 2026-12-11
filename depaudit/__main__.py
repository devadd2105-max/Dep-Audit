"""dep-audit: known-vulnerable and malicious packages in Python and JavaScript projects.

  python3 -m depaudit update-db PyPI.zip npm.zip [--db FILE]     # build the offline copy of OSV once
  python3 -m depaudit scan PATH [--db FILE] [--format text|md|json|html|alerts] [--fail-on high|medium|low|none] [--no-dev]
  python3 -m depaudit simulate FOLDER [--seed N] [--db FILE]
  python3 -m depaudit evaluate dev|heldout [--db FILE]
  python3 -m depaudit evaluate-versions dev|heldout PyPI.zip npm.zip
  python3 -m depaudit hard [--db FILE]

The export files are at https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip
(and /npm/all.zip). Dep-Audit never goes online itself.
"""
import argparse
import json
import socket
import sys

from . import audit, evaluate, evaluate_versions, hard_cases, manifests, osvdb, report, simulate

LEVEL = {"high": 0, "medium": 1, "low": 2}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="dep-audit", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    u = sub.add_parser("update-db", help="build the offline database from OSV export zips")
    u.add_argument("zips", nargs="+")
    s = sub.add_parser("scan", help="check a project folder or one dependency file")
    s.add_argument("path")
    s.add_argument("--format", default="text", choices=list(report.FORMATS) + ["alerts"])
    s.add_argument("--fail-on", default="high", choices=["high", "medium", "low", "none"])
    s.add_argument("--no-dev", action="store_true", help="leave out development-only dependencies")
    m = sub.add_parser("simulate", help="write a practice project with known-vulnerable pins")
    m.add_argument("folder")
    m.add_argument("--seed", type=int, default=7)
    e = sub.add_parser("evaluate", help="score on practice projects")
    e.add_argument("split", choices=["dev", "heldout"])
    v = sub.add_parser("evaluate-versions", help="compare the version logic with OSV's own lists")
    v.add_argument("split", choices=["dev", "heldout"])
    v.add_argument("zips", nargs="+")
    h = sub.add_parser("hard", help="run the hard cases that show its limits")
    for p in (u, s, m, e, h):
        p.add_argument("--db", default=osvdb.DEFAULT)
    a = ap.parse_args(argv)

    if a.cmd == "update-db":
        n = osvdb.build(a.zips, a.db)
        print(f"wrote {n} advisory entries to {a.db}")
        return 0
    if a.cmd == "evaluate-versions":
        print(json.dumps(evaluate_versions.run(a.zips, a.split), indent=1))
        return 0
    try:
        db = osvdb.load(a.db)
    except FileNotFoundError as err:
        print(err, file=sys.stderr)
        return 2
    if a.cmd == "evaluate":
        print(json.dumps(evaluate.run(db, evaluate.DEV if a.split == "dev" else evaluate.HELD_OUT), indent=1))
        return 0
    if a.cmd == "hard":
        print(hard_cases.render(db))
        return 0
    if a.cmd == "simulate":
        truth = simulate.make_project(a.folder, a.seed, db)
        print(f"wrote a practice project to {a.folder}: {len(truth['bad'])} vulnerable or malicious pins, {len(truth['good'])} safe ones")
        return 0

    deps, files, problems = manifests.find(a.path)
    if a.no_dev:
        deps = [d for d in deps if not d.dev]
    fs = audit.run(deps, db)
    loose = audit.unpinned(deps)
    scope = f"{len({(d.ecosystem, d.name.lower(), d.version) for d in deps if d.version})} pinned packages in {len(files)} file{'s' if len(files) != 1 else ''}"
    if problems:
        scope += f"; could not read {', '.join(problems)}"
    if a.format == "alerts":
        sys.stdout.write(report.as_alerts(fs, host=socket.gethostname()))
    else:
        sys.stdout.write(report.FORMATS[a.format](fs, scope, loose))
    if a.fail_on != "none" and any(LEVEL[f.severity] <= LEVEL[a.fail_on] for f in fs):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
