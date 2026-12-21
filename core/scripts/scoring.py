"""Exposure score: points per finding, sum per group (max. 100), network value = highest group.

points = severity base × spread × status factor
  severity: critical 40 · high 20 · medium 10 · low 5 · info 0
  spread:   1 host ×1 · 2–5 ×1.25 · 6–20 ×1.5 · >20 ×2 · count: domain → always ×1
  status:   OPEN 100 % · REVIEW 50 % · RESOLVED/INFO 0 % · MANUAL/NOT_CHECKED/ERROR: not checked
Unchecked findings count 0 points but lower the group's coverage. A group below `min_coverage`
counts as incomplete – its value is then a lower bound, not an all-clear.
All values can be overridden in scope.yaml under `scoring:`.
"""
from __future__ import annotations

DEFAULTS = {
    "severity": {"critical": 40, "high": 20, "medium": 10, "low": 5, "info": 0},
    "spread": [[1, 1.0], [5, 1.25], [20, 1.5], [None, 2.0]],   # up to n hosts → factor; None = above
    "status": {"OPEN": 1.0, "REVIEW": 0.5, "RESOLVED": 0.0, "INFO": 0.0},
    "aggregation": "max",                                       # max | mean
    "min_coverage": 0.5,
    "bands": [[25, "low"], [50, "medium"], [75, "elevated"], [101, "high"]],
    "groups": {
        "relay": "Relay & man-in-the-middle",
        "ad": "Active Directory & identity",
        "plain": "Cleartext & legacy systems",
        "surface": "Attack surface & exposure",
    },
}
# Catalogue/config files of older versions used German keys and values – still accepted.
SEV_ALIAS = {"kritisch": "critical", "hoch": "high", "mittel": "medium", "niedrig": "low"}
BAND_ALIAS = {"gering": "low", "mittel": "medium", "erhöht": "elevated", "hoch": "high"}


def meta(m: dict) -> tuple[str, str, bool]:
    """(group, severity, counted per domain) of a catalogue entry – English or old German keys."""
    sev = str(m.get("severity") or m.get("schwere") or "info").lower()
    cnt = m.get("count") or m.get("zaehlung")
    return (m.get("group") or m.get("gruppe") or "surface", SEV_ALIAS.get(sev, sev), cnt in ("domain", "domaene"))
CHECKED = ("OPEN", "REVIEW", "RESOLVED", "INFO")


def _cfg(cfg: dict) -> dict:
    c = {k: (dict(v) if isinstance(v, dict) else v) for k, v in DEFAULTS.items()}
    for k, v in ((cfg or {}).get("scoring") or {}).items():
        if k == "severity" and isinstance(v, dict):
            v = {SEV_ALIAS.get(str(a).lower(), str(a).lower()): b for a, b in v.items()}
        if k == "bands" and isinstance(v, list):
            v = [[a, BAND_ALIAS.get(b, b)] for a, b in v]
        if isinstance(v, dict) and isinstance(c.get(k), dict):
            c[k].update(v)
        else:
            c[k] = v
    return c


def spread_factor(n: int, c: dict) -> float:
    for limit, f in c["spread"]:
        if limit is None or n <= limit:
            return float(f)
    return 1.0


def band(v: int, c: dict) -> str:
    for limit, name in c["bands"]:
        if v < limit:
            return name
    return c["bands"][-1][1]


def _fmt(x: float) -> str:
    return f"{x:.2f}".rstrip("0").rstrip(".")


def score(findings: list, catalog: dict, cfg: dict | None = None) -> dict:
    """-> {"findings": {id: {...}}, "groups": [...], "overall", "band", "coverage", "incomplete"}"""
    c = _cfg(cfg or {})
    metas = {b["id"]: b for b in catalog.get("findings", [])}
    fmap = {f["id"]: f for f in findings}
    per: dict = {}
    for fid, m in metas.items():
        f = fmap.get(fid) or {"status": None, "affected": []}
        st = f.get("status")
        grp, sev, dom = meta(m)
        base = c["severity"].get(sev, 0)
        checked = st in CHECKED
        n = len(f.get("affected") or [])
        fac = 1.0 if dom else spread_factor(max(n, 1), c)
        sf = c["status"].get(st, 0.0) if checked else 0.0
        pts = round(base * fac * sf) if checked else 0
        per[fid] = {"group": grp, "severity": sev, "base": base, "factor": fac,
                    "status_factor": sf, "checked": checked, "points": pts, "scope": "domain" if dom else n,
                    "calc": f"{base} × {_fmt(fac)} × {round(sf * 100)} %" if checked else "not checked"}
    groups = []
    for key, name in c["groups"].items():
        fs = [(fid, p) for fid, p in per.items() if p["group"] == key]
        if not fs:
            continue
        chk = sum(p["checked"] for _, p in fs)
        cov = chk / len(fs)
        val = min(100, sum(p["points"] for _, p in fs))
        groups.append({"key": key, "name": name, "score": val if chk else None, "band": band(val, c),
                       "checked": chk, "total": len(fs), "coverage": cov, "incomplete": cov < c["min_coverage"],
                       "top": [fid for fid, p in sorted(fs, key=lambda x: -x[1]["points"]) if p["points"] > 0][:3]})
    vals = [g["score"] or 0 for g in groups]
    overall = (max(vals) if c["aggregation"] != "mean" else round(sum(vals) / len(vals))) if vals else 0
    chk = sum(p["checked"] for p in per.values())
    worst = max(groups, key=lambda g: g["score"] or -1) if groups else None
    return {"findings": per, "groups": groups, "overall": overall, "band": band(overall, c),
            "aggregation": c["aggregation"], "worst": worst["name"] if worst else "",
            "coverage": {"checked": chk, "total": len(per)},
            "incomplete": [g["name"] for g in groups if g["incomplete"]], "model": c}
