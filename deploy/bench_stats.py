"""Shared readers for benchmark metadata and per-machine Docker CPU samples."""
import datetime
import math
import re


def parse_kv(path):
    out = {}
    try:
        for line in path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            key = k.strip()
            if key == "result_valid" and out.get(key, "").startswith("no"):
                continue
            out[key] = v.strip()
    except OSError:
        pass
    return out


def samples(path, containers):
    """[(unix seconds, cores)] of the named containers, summed per sample."""
    out = []
    try:
        lines = path.read_text().splitlines()
    except OSError:
        return out
    for line in lines:
        ts, _, rest = line.partition(" ")
        try:
            t = datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()
        except ValueError:
            continue
        cores, seen = 0.0, False
        for item in rest.split(";"):
            m = re.match(r"\s*(\S+) cpu=([0-9]+(?:\.[0-9]+)?)%", item)
            if m and m.group(1) in containers:
                cores += float(m.group(2)) / 100.0
                seen = True
        if seen:
            out.append((t, cores))
    return out


def f(v, digits=1):
    if v is None or (isinstance(v, float) and math.isnan(v)):
        return "–"
    return f"{v:,.{digits}f}"


def machine_samples(d, prefix, containers, count=None):
    """Keep missing nodes in their original positions, even without metadata."""
    if count is None:
        indices = [int(m[1]) for p in d.glob(f"{prefix}*-docker-stats.log")
                   if (m := re.fullmatch(rf"{prefix}(\d+)-docker-stats\.log", p.name))]
        count = max(indices, default=0)
    return [samples(d / f"{prefix}{i}-docker-stats.log", containers) for i in range(1, count + 1)]
