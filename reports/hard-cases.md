| Case | Should warn? | Dep-Audit said | Right? |
|---|---|---|---|
| Plain old pin: lodash 4.17.15 in package-lock.json | yes | high: lodash 4.17.15, 5 known flaws | yes |
| Hijacked package: flatmap-stream 0.1.1 (the 2018 event-stream attack) | yes | high: flatmap-stream 0.1.1, malicious package | yes |
| Dev-only test tool with a flaw, scanned with --no-dev | no | nothing | yes |
| Range only, no lock file: Django>=3.2 (pip may install a flawed 3.2.x) | yes | no finding; 1 unpinned listed as unchecked | no |
| Library copied into the repo: lodash 4.17.15 pasted into static/js, no manifest | yes | nothing | no |
| Installed from a git link: requests @ git+https://github.com/psf/requests@v2.19.0 | yes | no finding; 1 unpinned listed as unchecked | no |
| Typo-squat name nobody has reported yet: reqeusts==2.31.0 | yes | nothing | no |
| Flaw published after the database was built: requests 2.19.0 | yes | nothing | no |
| Distro build with the fixes backported: Django 3.2.0+ubuntu1 | no | high: Django 3.2.0+ubuntu1, 38 known flaws | no |
| Flawed functions never called: lodash 4.17.15, code only uses _.chunk | no | high: lodash 4.17.15, 5 known flaws | no |
