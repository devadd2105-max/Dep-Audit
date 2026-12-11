import contextlib
import gzip
import io
import json
import os
import tempfile
import unittest
import zipfile

from depaudit import audit, cvss, manifests, osvdb, report
from depaudit.__main__ import main
from depaudit.versions import in_range, normal_name, parse

# Made-up packages, so the tests never depend on the real advisory data.
RECORDS = [
    {"id": "GHSA-test-0001", "aliases": ["CVE-2099-0001"], "summary": "demo-lib lets anyone read files",
     "database_specific": {"severity": "HIGH"},
     "affected": [{"package": {"ecosystem": "PyPI", "name": "Demo_Lib"},
                   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "1.4.2"}]}]}]},
    {"id": "PYSEC-2099-1", "aliases": ["CVE-2099-0001"], "summary": "same flaw, second source",
     "affected": [{"package": {"ecosystem": "PyPI", "name": "demo-lib"},
                   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.4.2"}]}]}]},
    {"id": "GHSA-test-0002", "summary": "small leak", "database_specific": {"severity": "LOW"},
     "affected": [{"package": {"ecosystem": "npm", "name": "tiny-pad"},
                   "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "2.0.0"}]}]}]},
    {"id": "MAL-2099-1", "summary": "Malicious code in evil-pkg",
     "affected": [{"package": {"ecosystem": "npm", "name": "evil-pkg"}, "versions": ["9.9.9"]}]},
    {"id": "GHSA-test-0003", "withdrawn": "2099-01-01T00:00:00Z", "summary": "taken back",
     "affected": [{"package": {"ecosystem": "npm", "name": "tiny-pad"}, "versions": ["3.0.0"]}]},
]


def make_db(folder):
    z = os.path.join(folder, "all.zip")
    with zipfile.ZipFile(z, "w") as zf:
        for r in RECORDS:
            zf.writestr(r["id"] + ".json", json.dumps(r))
        zf.writestr("broken.json", "{not json")
    path = os.path.join(folder, "osv.json.gz")
    osvdb.build([z], path)
    return path


def write(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write(text if isinstance(text, str) else json.dumps(text))


def run_cli(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = main(list(args))
    return code, out.getvalue()


class Versions(unittest.TestCase):
    def test_pep440_order(self):
        order = ["1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.1"]
        keys = [parse(v, "PyPI") for v in order]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(parse("1.0", "PyPI"), parse("1.0.0", "PyPI"))
        self.assertGreater(parse("1!0.1", "PyPI"), parse("2.0", "PyPI"))

    def test_semver_order(self):
        order = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0"]
        keys = [parse(v, "npm") for v in order]
        self.assertEqual(keys, sorted(keys))
        self.assertIsNone(parse("not-a-version", "npm"))

    def test_ranges(self):
        ev = [{"introduced": "1.0"}, {"fixed": "1.4.2"}]
        self.assertFalse(in_range("0.9", ev, "PyPI"))
        self.assertTrue(in_range("1.4.1", ev, "PyPI"))
        self.assertFalse(in_range("1.4.2", ev, "PyPI"))
        self.assertTrue(in_range("2.0.0", [{"introduced": "0"}, {"last_affected": "2.0.0"}], "npm"))
        self.assertFalse(in_range("2.0.1", [{"introduced": "0"}, {"last_affected": "2.0.0"}], "npm"))
        self.assertIsNone(in_range("1.0", [{"introduced": "0"}, {"fixed": "7.2.0-12.1~deb"}], "npm"))

    def test_names(self):
        self.assertEqual(normal_name("Demo_Lib", "PyPI"), "demo-lib")
        self.assertEqual(normal_name("Demo.Lib", "PyPI"), "demo-lib")


class Cvss(unittest.TestCase):
    def test_known_scores(self):
        self.assertEqual(cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)
        self.assertEqual(cvss.base_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), 7.8)
        self.assertEqual(cvss.level(0.0), "low")
        self.assertEqual(cvss.level(9.0), "critical")


class Readers(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()

    def names(self, deps):
        return sorted((d.name, d.version) for d in deps)

    def test_requirements(self):
        write(self.root, "base.txt", "demo-lib==1.2 ; python_version >= '3.8'\n")
        write(self.root, "requirements.txt", "-r base.txt\nDemo_Lib[extra]==1.3 \\\n  --hash=sha256:abc\nflask>=2\n"
              "pkg @ git+https://example.org/pkg.git#egg=pkg\n./local\n# note\n")
        deps, files, problems = manifests.find(self.root)
        self.assertEqual(self.names(d for d in deps if d.version), [("Demo_Lib", "1.3"), ("demo-lib", "1.2")])
        self.assertEqual(sorted(d.name for d in deps if not d.version), ["flask", "pkg"])
        self.assertEqual(problems, [])

    def test_package_lock_v1_and_v3(self):
        write(self.root, "a/package-lock.json", {"lockfileVersion": 3, "packages": {"": {}, "node_modules/tiny-pad": {"version": "1.0.0"},
              "node_modules/x/node_modules/@s/y": {"version": "2.0.0", "dev": True}, "node_modules/linked": {"link": True}}})
        write(self.root, "b/package-lock.json", {"lockfileVersion": 1, "dependencies": {"tiny-pad": {"version": "1.1.0",
              "dependencies": {"evil-pkg": {"version": "9.9.9"}}}, "g": {"version": "git+https://x"}}})
        deps, _, _ = manifests.find(self.root)
        self.assertEqual(self.names(deps), [("@s/y", "2.0.0"), ("evil-pkg", "9.9.9"), ("tiny-pad", "1.0.0"), ("tiny-pad", "1.1.0")])
        self.assertTrue(next(d for d in deps if d.name == "@s/y").dev)

    def test_yarn_pnpm_poetry(self):
        write(self.root, "y/yarn.lock", '# yarn lockfile v1\n\n"tiny-pad@^1.0.0", tiny-pad@1.x:\n  version "1.0.3"\n'
              '\n"@s/y@npm:^2":\n  version: 2.1.0\n')
        write(self.root, "p/pnpm-lock.yaml", "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      left-pad:\n"
              "        version: 1.3.0\npackages:\n  tiny-pad@1.0.4:\n    resolution: {integrity: x}\n  '@s/y@2.2.0':\n"
              "    resolution: {integrity: y}\n")
        write(self.root, "q/poetry.lock", '[[package]]\nname = "demo-lib"\nversion = "1.4.0"\n')
        deps, _, _ = manifests.find(self.root)
        self.assertEqual(self.names(deps), [("@s/y", "2.1.0"), ("@s/y", "2.2.0"), ("demo-lib", "1.4.0"), ("tiny-pad", "1.0.3"), ("tiny-pad", "1.0.4")])

    def test_lock_wins_over_package_json(self):
        write(self.root, "package.json", {"dependencies": {"tiny-pad": "^1.0.0"}})
        write(self.root, "yarn.lock", "tiny-pad@^1.0.0:\n  version \"1.0.3\"\n")
        deps, files, _ = manifests.find(self.root)
        self.assertEqual(files, ["yarn.lock"])

    def test_broken_files_are_problems_not_crashes(self):
        write(self.root, "package-lock.json", "{oops")
        write(self.root, "Pipfile.lock", "[1, 2]")
        deps, files, problems = manifests.find(self.root)
        self.assertEqual(deps, [])
        self.assertEqual(len(problems), 2)


class Audit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.dbpath = make_db(cls.tmp)
        cls.db = osvdb.load(cls.dbpath)

    def test_withdrawn_and_broken_records_left_out(self):
        self.assertEqual(self.db["entries"], 4)

    def test_findings_merge_aliases_and_give_the_fix(self):
        deps = [manifests.Dep("PyPI", "Demo.Lib", "1.3", "requirements.txt"), manifests.Dep("PyPI", "demo-lib", "1.4.2", "r.txt"),
                manifests.Dep("npm", "tiny-pad", "2.0.0", "package-lock.json"), manifests.Dep("npm", "tiny-pad", "3.0.0", "package-lock.json")]
        fs = audit.run(deps, self.db)
        self.assertEqual([(f.name, f.version, f.severity) for f in fs], [("Demo.Lib", "1.3", "high"), ("tiny-pad", "2.0.0", "low")])
        self.assertEqual(len(fs[0].vulns), 1)
        self.assertEqual(fs[0].fix, "1.4.2")
        self.assertEqual(fs[1].fix, "")

    def test_malicious_is_high_with_no_fix(self):
        fs = audit.run([manifests.Dep("npm", "evil-pkg", "9.9.9", "package-lock.json")], self.db)
        self.assertTrue(fs[0].malicious)
        self.assertEqual((fs[0].severity, fs[0].fix), ("high", ""))

    def test_reports_and_alerts(self):
        fs = audit.run([manifests.Dep("npm", "evil-pkg", "9.9.9", "package-lock.json"),
                        manifests.Dep("PyPI", "demo-lib", "1.0", "requirements.txt")], self.db)
        for name, fn in report.FORMATS.items():
            self.assertTrue(fn(fs, "2 pinned packages in 2 files", []), name)
        alerts = [json.loads(line) for line in report.as_alerts(fs, host="ci").splitlines()]
        self.assertEqual({a["schema"] for a in alerts}, {"defence-alert/1"})
        self.assertEqual({a["layer"] for a in alerts}, {"dependencies"})
        self.assertEqual(sorted(a["technique"] for a in alerts), ["", "T1195.001"])

    def test_cli_exit_codes(self):
        proj = tempfile.mkdtemp()
        write(proj, "requirements.txt", "demo-lib==1.1\n")
        self.assertEqual(run_cli("scan", proj, "--db", self.dbpath)[0], 1)
        self.assertEqual(run_cli("scan", proj, "--db", self.dbpath, "--fail-on", "none")[0], 0)
        write(proj, "requirements.txt", "demo-lib==1.5\n")
        code, out = run_cli("scan", proj, "--db", self.dbpath)
        self.assertEqual(code, 0)
        self.assertEqual(run_cli("scan", proj, "--db", os.path.join(proj, "missing.gz"))[0], 2)

    def test_db_file_is_plain_gzip_json(self):
        with gzip.open(self.dbpath, "rt") as fh:
            self.assertIn("db", json.load(fh))


if __name__ == "__main__":
    unittest.main()
