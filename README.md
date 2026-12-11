<!-- terminal-header:start -->
<p align="center"><img src="assets/banner.svg" alt="Dep-Audit: what your project pulls in" width="100%"></p>

<p align="center"><a href="https://devadd2105-max.github.io/Dep-Audit/"><b>Project page</b></a> · <a href="https://devadd2105-max.github.io/Dep-Audit/#run">Run it</a> · <a href="https://devadd2105-max.github.io/">Portfolio</a> · Built by Balamurugan <b>Devadarshan</b></p>
<!-- terminal-header:end -->

# Dep-Audit

Checks a Python or JavaScript project's dependency files for package versions with known security flaws, and for packages that are known to be malicious. It reads lock files and pinned requirements, looks every exact version up in an offline copy of the [OSV](https://osv.dev) advisory database, and says which flaws apply, how serious they are and the lowest version that fixes them all. It is the **dependencies layer** of a defence-in-depth set of tools, and it writes the shared `defence-alert/1` format so a hub can join its alerts with the other layers.

Python 3.10+ with no other packages. It never goes online, installs anything or runs any package code: it only reads text files.

## What it checks

| Check | How | Severity |
|---|---|---|
| Known flaws | Each exact version is checked against every OSV advisory for that package: the published list of affected versions, and the version ranges (`introduced`, `fixed`, `last_affected`) compared with Python's PEP 440 or npm's semver ordering | GitHub's level for the advisory, else the CVSS 3.x score worked out from its vector: critical and high are **high**, medium and unknown are **medium** |
| Malicious packages | OSV's `MAL-` records, such as hijacked or typo-squat packages that steal secrets | Always **high**, with the advice to treat any machine that installed it as compromised (ATT&CK T1195.001) |
| Fix version | The lowest version above the current one that none of the matching advisories affect | |
| Duplicates | Advisories from GitHub, PyPA and OSV that share an id or a CVE are counted once | |
| Ranges and links | Dependencies given only as a range (`flask>=2`, `^4.17.0`) or a download link are listed as unchecked, because the version that gets installed cannot be known from them | |

Files it reads: `requirements*.txt` and `constraints.txt` (with `-r`/`-c` includes, extras, markers and hashes), `poetry.lock`, `uv.lock`, `Pipfile.lock`, `package-lock.json` and `npm-shrinkwrap.json` (versions 1 to 3), `yarn.lock` (classic and Berry), `pnpm-lock.yaml`, and `package.json` when there is no lock file. A lock file is used in place of the looser file next to it.

## Run it

```bash
# once: download OSV's free export files and build the offline copy (about 6 MB)
curl -LO https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip && mv all.zip PyPI.zip
curl -LO https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip && mv all.zip npm.zip
python3 -m depaudit update-db PyPI.zip npm.zip

python3 -m depaudit scan path/to/project                     # exit code 1 if anything high is found
python3 -m depaudit scan package-lock.json --format md        # or html, json, alerts
python3 -m depaudit scan . --no-dev --fail-on medium          # leave out test-only packages; stricter gate
python3 -m depaudit simulate practice --seed 7                # a practice project with known-bad pins
python3 -m depaudit evaluate heldout
python3 -m depaudit hard
```

In a CI pipeline, `scan` exits 1 when a finding reaches `--fail-on` (default high), 0 when it does not, and 2 when there is no database.

## Results

**Version logic against OSV's own answers.** Most OSV records list every published version they affect next to their ranges. For every package version seen in the export, the range logic was asked whether it is affected, and compared with that list. The records whose id hashes to 0 mod 10 were used while building; the other 90% were checked once at the end.

| | Dev (10%) | Held out (90%) |
|---|---|---|
| Records | 1,815 | 15,904 |
| Version checks | 301,949 | 2,671,254 |
| Answers that agree with OSV | 294,482 | 2,600,483 |
| Ranges say affected, version not in OSV's list | 7,467 | 70,727 |
| Ranges say safe, version in OSV's list | 0 | 44 |
| Ranges written in a form it cannot read | 184 | 1,234 |
| CVSS level matches GitHub's level | 876 / 882 | 7,590 / 7,639 |

The "not in OSV's list" cases are mostly versions that OSV's list leaves out (deleted releases, or lists built before a version was published), so the scanner leans towards warning. The 44 "said safe" cases come from 9 records whose ranges contradict themselves (several `last_affected` events, overlapping ranges, a pre-release before `introduced`); the scanner also checks each record's published list, so it flags all 44. When a range cannot be read, the finding says so and asks for a check by hand. The CVSS differences are advisories where GitHub chose a different level from the one the vector gives.

**Practice projects.** `simulate` writes projects in all nine file formats, with real package names and versions from the database, awkward writing (mixed-case names, extras, markers, hashes, includes, links, unpinned decoys) and sometimes a malicious package. Because the expected answer uses the same lookup, this tests the file readers, not the advisory logic above.

| | Dev (seeds 1–10) | Held out (seeds 101–200) |
|---|---|---|
| Vulnerable or malicious pins found | 487 / 487 | 4,735 / 4,735 |
| Safe pins flagged | 0 | 0 |
| Every one of the nine formats | full | full |

**Real projects.**

| Project | Result |
|---|---|
| OWASP NodeGoat `package-lock.json`, checked against `npm audit --package-lock-only` (npm's own tool) | Same 84 flawed packages; all 221 of npm's advisories matched; no advisory that npm did not list. Dep-Audit also marks `fsevents 1.2.9` as malicious (MAL-2023-462): old builds that download a binary from a domain that was later taken over. 93 high, 37 medium, 8 low over 1,091 pinned packages ([report](reports/owasp-nodegoat.md)) |
| OWASP PyGoat `requirements.txt` | 12 high and 3 medium out of 32 pins; Django 4.2 alone has 51 advisories, all fixed by 5.2.17 ([report](reports/owasp-pygoat.md)) |
| Damaged files | 1,500 practice projects with random bytes changed, cut or added: 0 crashes; files that cannot be read are named as problems |

**Hard cases**, built to show where it stops working (`python3 -m depaudit hard`): 3 of 10 right.

| Case | Should warn? | Dep-Audit said | Right? |
|---|---|---|---|
| Plain old pin: lodash 4.17.15 in package-lock.json | yes | high, 5 known flaws | yes |
| Hijacked package: flatmap-stream 0.1.1 (the 2018 event-stream attack) | yes | high, malicious package | yes |
| Dev-only test tool with a flaw, scanned with --no-dev | no | nothing | yes |
| Range only, no lock file: Django>=3.2 | yes | listed as unchecked, no finding | no |
| Library copied into the repo with no manifest | yes | nothing | no |
| Installed from a git link | yes | listed as unchecked, no finding | no |
| Typo-squat name nobody has reported yet | yes | nothing | no |
| Flaw published after the database was built | yes | nothing | no |
| Distro build with the fixes backported (Django 3.2.0+ubuntu1) | no | high | no |
| Flawed functions never called by the code | no | high | no |

## Limits

- **It knows only what OSV knows, as of the day the copy was built.** Rebuild the database often; a flaw or a malicious package published after that day is missed. A typo-squat that nobody has reported is missed too.
- **No lock file, no answer.** Ranges and download links are listed, not checked. Commit a lock file.
- **Only what the files declare.** Code copied into the repo, packages installed by hand, Docker base images and system packages are not seen.
- **No reachability.** It cannot tell whether your code calls the flawed function, so a finding means "this version has a flaw", not "you can be attacked". Read the advisory before deciding how urgent it is.
- **Backported fixes look unfixed.** A distro or vendor build that patched the flaw without changing the version number is still flagged.
- **Python and JavaScript only**, and `yarn.lock` and `pnpm-lock.yaml` do not say which packages are test-only, so `--no-dev` cannot remove them there.
- While this was built, OSV's live API could not be reached from the build machine, so the results above use OSV's official offline export files. The scanner itself always works offline.

## Output for the hub

`--format alerts` writes one `defence-alert/1` JSON line per finding, with layer `dependencies`, the package as the entity (`npm:lodash@4.17.15`), the advisory ids as evidence and the fix as the next step. Malicious packages carry ATT&CK T1195.001 (supply chain compromise); ordinary flaws carry no technique, because a flawed library is a weakness, not an attack. A sample is in [reports/owasp-nodegoat-alerts.jsonl](reports/owasp-nodegoat-alerts.jsonl).

## Safety

Dep-Audit reads text files only. It does not install, import or run any package, and it does not contact package registries or advisory services; the database comes from files you download yourself. The practice projects are lists of names and version numbers, with no package code. It is for checking projects you own or are allowed to review.
