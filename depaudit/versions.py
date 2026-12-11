"""Version ordering for PyPI (PEP 440) and npm (SemVer 2.0), written from the two specs.
parse() returns a key that sorts correctly, or None when the text is not a valid version."""
import re

_PEP440 = re.compile(r"""^\s*v?
    (?:(?P<epoch>\d+)!)?
    (?P<release>\d+(?:\.\d+)*)
    (?:[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>\d+)?)?
    (?:(?:-(?P<post_n1>\d+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>\d+)?))?
    (?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>\d+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    \s*$""", re.X | re.I)
_PRE = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}
NEG, POS = (-1,), (10 ** 18,)


def pep440(v):
    m = _PEP440.match(str(v))
    if not m:
        return None
    rel = [int(x) for x in m["release"].split(".")]
    while len(rel) > 1 and rel[-1] == 0:
        rel.pop()
    pre = (_PRE[m["pre_l"].lower()], int(m["pre_n"] or 0)) if m["pre_l"] else None
    post = int(m["post_n1"] or m["post_n2"] or 0) if (m["post_n1"] is not None or m["post_l"]) else None
    dev = int(m["dev_n"] or 0) if m["dev_l"] else None
    if pre is None and post is None and dev is not None:
        pre_k = NEG                     # 1.0.dev1 comes before 1.0a1
    elif pre is None:
        pre_k = POS
    else:
        pre_k = pre
    post_k = NEG if post is None else (post,)
    dev_k = POS if dev is None else (dev,)
    local = tuple((0, int(p)) if p.isdigit() else (-1, p) for p in re.split(r"[-_.]", m["local"].lower())) if m["local"] else ()
    return (int(m["epoch"] or 0), tuple(rel), pre_k, post_k, dev_k, local)


_SEMVER = re.compile(r"^\s*[v=]?\s*(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
                     r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
                     r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?\s*$")


def semver(v):
    m = _SEMVER.match(str(v))
    if not m:
        return None
    core = (int(m[1]), int(m[2]), int(m[3]))
    if m[4] is None:
        return (core, (1,))            # a release sorts after any of its pre-releases
    ids = tuple((0, int(x), "") if x.isdigit() else (1, 0, x) for x in m[4].split("."))
    return (core, (0, ids))


def parse(v, ecosystem):
    return pep440(v) if ecosystem == "PyPI" else semver(v)


def normal_name(name, ecosystem):
    name = name.strip()
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name.lower()


def in_range(v, events, ecosystem):
    """OSV range check: walk the events in version order (introduced '0' first)."""
    key = parse(v, ecosystem)
    if key is None:
        return None
    evs = []
    for e in events:
        for kind, val in e.items():
            if kind not in ("introduced", "fixed", "last_affected"):
                continue
            if kind == "introduced" and val == "0":
                evs.append((0, None, kind))
                continue
            k = parse(val, ecosystem)
            if k is None:
                return None
            evs.append((1, k, kind))
    evs.sort(key=lambda x: (x[0], x[1] if x[1] is not None else ()))
    affected = False
    for _, k, kind in evs:
        if kind == "introduced" and (k is None or key >= k):
            affected = True
        elif kind == "fixed" and key >= k:
            affected = False
        elif kind == "last_affected" and key > k:
            affected = False
    return affected
