"""Cases built to show where Dep-Audit stops working. Each one is a tiny project with one
twist. 'Should warn' is what a careful reviewer would want; real package names and real
advisories from the OSV copy are used, nothing is installed or run."""
import copy
import json
import os
import tempfile

from . import audit, manifests

LODASH_LOCK = {"name": "app", "lockfileVersion": 3, "requires": True,
               "packages": {"": {"name": "app", "dependencies": {"lodash": "4.17.15"}},
                            "node_modules/lodash": {"version": "4.17.15"}}}


def _project(files):
    root = tempfile.mkdtemp(prefix="depaudit-hard-")
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text if isinstance(text, str) else json.dumps(text))
    return root


def _scan(db, files, no_dev=False):
    deps, _, _ = manifests.find(_project(files))
    if no_dev:
        deps = [d for d in deps if not d.dev]
    return audit.run(deps, db), audit.unpinned(deps)


def _said(found, loose):
    if found:
        f = found[0]
        what = "malicious package" if f.malicious else f"{len(f.vulns)} known flaws"
        return f"{f.severity}: {f.name} {f.version}, {what}"
    if loose:
        return f"no finding; {len(loose)} unpinned listed as unchecked"
    return "nothing"


def cases(db):
    yield ("Plain old pin: lodash 4.17.15 in package-lock.json", True,
           {"package-lock.json": LODASH_LOCK}, {}, None)
    yield ("Hijacked package: flatmap-stream 0.1.1 (the 2018 event-stream attack)", True,
           {"requirements.txt": "", "package-lock.json": {"lockfileVersion": 3, "packages": {"": {}, "node_modules/flatmap-stream": {"version": "0.1.1"}}}}, {}, None)
    yield ("Dev-only test tool with a flaw, scanned with --no-dev", False,
           {"package-lock.json": {"lockfileVersion": 3, "packages": {"": {}, "node_modules/lodash": {"version": "4.17.15", "dev": True}}}}, {"no_dev": True}, None)
    yield ("Range only, no lock file: Django>=3.2 (pip may install a flawed 3.2.x)", True,
           {"requirements.txt": "Django>=3.2\n"}, {}, None)
    yield ("Library copied into the repo: lodash 4.17.15 pasted into static/js, no manifest", True,
           {"static/js/lodash.js": "/**\n * @license\n * Lodash <https://lodash.com/>\n */\n;(function(){var VERSION='4.17.15';}());\n"}, {}, None)
    yield ("Installed from a git link: requests @ git+https://github.com/psf/requests@v2.19.0", True,
           {"requirements.txt": "requests @ git+https://github.com/psf/requests@v2.19.0\n"}, {}, None)
    yield ("Typo-squat name nobody has reported yet: reqeusts==2.31.0", True,
           {"requirements.txt": "reqeusts==2.31.0\n"}, {}, None)
    yield ("Flaw published after the database was built: requests 2.19.0", True,
           {"requirements.txt": "requests==2.19.0\n"}, {}, ("PyPI", "requests"))
    yield ("Distro build with the fixes backported: Django 3.2.0+ubuntu1", False,
           {"requirements.txt": "Django==3.2.0+ubuntu1\n"}, {}, None)
    yield ("Flawed functions never called: lodash 4.17.15, code only uses _.chunk", False,
           {"package-lock.json": LODASH_LOCK, "index.js": "const _ = require('lodash');\nconsole.log(_.chunk([1, 2, 3, 4], 2));\n"}, {}, None)


def run(db):
    for what, should, files, opts, drop in cases(db):
        use = db
        if drop:
            use = copy.copy(db)
            use["db"] = dict(db["db"])
            use["db"][drop[0]] = {k: v for k, v in db["db"][drop[0]].items() if k != drop[1]}
        found, loose = _scan(use, files, **opts)
        warned = bool(found)
        yield what, should, _said(found, loose), warned == should


def render(db):
    out = ["| Case | Should warn? | Dep-Audit said | Right? |", "|---|---|---|---|"]
    for what, should, said, ok in run(db):
        out.append(f"| {what} | {'yes' if should else 'no'} | {said} | {'yes' if ok else 'no'} |")
    return "\n".join(out)
