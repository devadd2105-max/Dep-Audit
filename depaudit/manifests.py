"""Find and read dependency files. Exact versions come from lock files and pinned requirements;
ranges (package.json, 'flask>=2') are noted, because the version installed cannot be known from them."""
import json
import os
import re
from dataclasses import dataclass

try:
    import tomllib
except ImportError:          # Python 3.10
    tomllib = None


@dataclass
class Dep:
    ecosystem: str          # PyPI | npm
    name: str
    version: str            # exact version, or "" when only a range is known
    file: str
    spec: str = ""          # the range, when there is no exact version
    dev: bool = False


SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", ".tox", "site-packages", "dist", "build", ".mypy_cache"}
LOCKS = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock", "uv.lock"}
_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*?)\s*(?:;.*)?$")


def _read(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def requirements(path, root, seen=None):
    seen = seen or set()
    if os.path.realpath(path) in seen:
        return []
    seen.add(os.path.realpath(path))
    out = []
    rel = os.path.relpath(path, root)
    for raw in _read(path).splitlines():
        line = raw.split(" #")[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-r ", "--requirement ", "-c ", "--constraint ")):
            inc = os.path.join(os.path.dirname(path), line.split(None, 1)[1].strip())
            if os.path.isfile(inc):
                out += requirements(inc, root, seen)
            continue
        direct = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*@\s*(\S+)", line)
        if direct:               # 'pkg @ git+https://...': installed from a link, so no version to check
            out.append(Dep("PyPI", direct.group(1), "", rel, spec="@ " + direct.group(3).split("#")[0][:80]))
            continue
        if line.startswith("-") or "://" in line or line.startswith((".", "/")):
            continue
        m = _REQ.match(line)
        if not m:
            continue
        name, spec = m.group(1), m.group(3).replace(" ", "")
        spec = spec.split("--hash")[0].rstrip("\\").strip()
        pin = re.fullmatch(r"===?([^,;<>=!~*]+)", spec)
        out.append(Dep("PyPI", name, pin.group(1) if pin else "", rel, spec=spec if not pin else ""))
    return out


def pipfile_lock(path, root):
    data = json.loads(_read(path))
    out = []
    for sec in ("default", "develop"):
        for name, info in (data.get(sec) or {}).items():
            v = str((info or {}).get("version", "")).lstrip("=")
            if v:
                out.append(Dep("PyPI", name, v, os.path.relpath(path, root), dev=sec == "develop"))
    return out


def toml_lock(path, root):
    """poetry.lock and uv.lock: [[package]] tables with name and version."""
    text = _read(path)
    rel = os.path.relpath(path, root)
    if tomllib:
        try:
            data = tomllib.loads(text)
            return [Dep("PyPI", p["name"], str(p["version"]), rel, dev=p.get("category") == "dev")
                    for p in data.get("package", []) if p.get("name") and p.get("version")]
        except (tomllib.TOMLDecodeError, TypeError):
            pass
    out = []
    for block in text.split("[[package]]")[1:]:
        n = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        v = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        if n and v:
            out.append(Dep("PyPI", n.group(1), v.group(1), rel))
    return out


def package_lock(path, root):
    data = json.loads(_read(path))
    rel = os.path.relpath(path, root)
    out = []
    pk = data.get("packages")
    if isinstance(pk, dict) and pk:
        for key, info in pk.items():
            if not key or not isinstance(info, dict) or info.get("link"):
                continue
            name = info.get("name") or key.rsplit("node_modules/", 1)[-1]
            if info.get("version"):
                out.append(Dep("npm", name, str(info["version"]), rel, dev=bool(info.get("dev"))))
        return out

    def walk(deps):
        for name, info in (deps or {}).items():
            if isinstance(info, dict):
                if info.get("version") and not str(info["version"]).startswith(("file:", "git", "http")):
                    out.append(Dep("npm", name, str(info["version"]), rel, dev=bool(info.get("dev"))))
                walk(info.get("dependencies"))
    walk(data.get("dependencies"))
    return out


def yarn_lock(path, root):
    out = []
    rel = os.path.relpath(path, root)
    head = None
    for line in _read(path).splitlines():
        if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
            first = line.rstrip(":").split(",")[0].strip().strip('"')
            at = first.rfind("@")
            head = first[:at] if at > 0 else first
            if head == "__metadata":
                head = None
            continue
        m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)
        if head and m:
            v = m.group(1)
            if "@workspace:" not in line and not v.startswith("0.0.0-use.local"):
                out.append(Dep("npm", head, v, rel))
            head = None
    return out


def pnpm_lock(path, root):
    out = []
    rel = os.path.relpath(path, root)
    in_pk = False
    for line in _read(path).splitlines():
        if re.match(r"^(packages|snapshots):\s*$", line):
            in_pk = line.startswith("packages")
            continue
        if re.match(r"^\S", line):
            in_pk = False
        m = re.match(r"^  '?/?((?:@[^/@]+/)?[^@/'\s]+)[@/]([0-9][^('\s:]*)", line) if in_pk else None
        if m:
            out.append(Dep("npm", m.group(1), m.group(2), rel))
    return out


def package_json(path, root):
    data = json.loads(_read(path))
    out = []
    for sec in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(sec) or {}).items():
            spec = str(spec)
            exact = re.fullmatch(r"=?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)", spec.strip())
            out.append(Dep("npm", name, exact.group(1) if exact else "", os.path.relpath(path, root),
                           spec="" if exact else spec, dev=sec == "devDependencies"))
    return out


READERS = {"package-lock.json": package_lock, "npm-shrinkwrap.json": package_lock, "yarn.lock": yarn_lock,
           "pnpm-lock.yaml": pnpm_lock, "poetry.lock": toml_lock, "uv.lock": toml_lock, "Pipfile.lock": pipfile_lock}


def find(root):
    """All dependencies in a folder (or one file). Returns (deps, files read, problems)."""
    files, problems, deps = [], [], []
    if os.path.isfile(root):
        cand = [root]
        root = os.path.dirname(root) or "."
    else:
        cand = []
        for d, dirs, fs in os.walk(root):
            dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
            cand += [os.path.join(d, f) for f in sorted(fs)]
    by_dir = {}
    for p in cand:
        by_dir.setdefault(os.path.dirname(p), set()).add(os.path.basename(p))
    for p in cand:
        base = os.path.basename(p)
        here = by_dir[os.path.dirname(p)]
        try:
            if base in READERS:
                got = READERS[base](p, root)
            elif base == "package.json" and not here & {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}:
                got = package_json(p, root)
            elif re.fullmatch(r"(.*[-_])?requirements([-_.].*)?\.txt|constraints\.txt", base) and not here & {"poetry.lock", "Pipfile.lock", "uv.lock"}:
                got = requirements(p, root)
            else:
                continue
        except (ValueError, OSError, UnicodeDecodeError, AttributeError, TypeError) as e:
            problems.append(f"{os.path.relpath(p, root)}: {type(e).__name__}")
            continue
        files.append(os.path.relpath(p, root))
        deps += got
    return deps, files, problems
