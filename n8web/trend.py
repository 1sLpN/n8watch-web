"""Key figures for "Runs & trend" – computed from the imported full runs (and re-checks for the run table)."""
from __future__ import annotations

import json
from datetime import datetime, timedelta

PERIODS = {"4w": ("4 weeks", 28), "8w": ("8 weeks", 56), "6m": ("6 months", 183), "all": ("all runs", None)}
GROUP_COLOR = {"relay": "#b48cff", "ad": "#57b8ff", "plain": "#ffd23f", "surface": "#56e0bf"}


def _dt(s):
    try:
        return datetime.fromisoformat(str(s)[:19])
    except ValueError:
        return None


def spark(vals, w=80, h=24):
    vals = [v for v in vals if v is not None]
    if len(vals) < 2:
        return f"0,{h / 2} {w},{h / 2}"
    mx, mn = max(vals), min(vals)
    r = (mx - mn) or 1
    return " ".join(f"{i * w / (len(vals) - 1):.1f},{h - 2 - (v - mn) / r * (h - 4):.1f}" for i, v in enumerate(vals))


def compute(con, data_of, profile: str, period: str, mstatus: dict, today: datetime | None = None) -> dict:
    """data_of(run_id) -> result dict (cached by the caller)."""
    import changes  # n8watch
    today = today or datetime.now()
    label, days = PERIODS.get(period, PERIODS["8w"])
    allfull = [dict(r, score=json.loads(r["score"] or "{}")) for r in con.execute(
        "SELECT id, profile, started, finished, n_hosts, exposure, band, cov_checked, cov_total, n_open, n_review, score "
        "FROM runs WHERE profile=? ORDER BY started, id", (profile,))]
    if not allfull:
        return {}
    last = _dt(allfull[-1]["started"]) or today
    since = (last - timedelta(days=days)) if days else None
    runs = [r for r in allfull if not since or (_dt(r["started"]) or last) >= since]
    if len(runs) < 1:
        runs = allfull[-1:]
    ids = [r["id"] for r in runs]
    # per run: affected entries open/review/info
    ent = {}
    for row in con.execute(f"SELECT run_id, status, SUM(n_affected) n FROM findings WHERE run_id IN ({','.join('?' * len(ids))}) "
                           "GROUP BY run_id, status", ids):
        ent.setdefault(row["run_id"], {})[row["status"]] = row["n"] or 0
    for r in runs:
        e = ent.get(r["id"], {})
        r["e_open"], r["e_review"], r["e_info"] = e.get("OPEN", 0), e.get("REVIEW", 0), e.get("INFO", 0)
        r["entries"] = r["e_open"] + r["e_review"]
    # changes between consecutive full runs (fixed / newly affected / open again)
    prev_all = {r["id"]: (allfull[i - 1]["id"] if i else None) for i, r in enumerate(allfull)}
    pairs = []
    for r in runs:
        p = prev_all.get(r["id"])
        if not p:
            pairs.append({"id": r["id"], "fixed": 0, "new": 0, "newdev": 0, "again": []})
            continue
        cur, prv = data_of(r["id"]), data_of(p)
        ch = changes.compare(cur, prv) or {"rows": []}
        pm = {f["id"]: f["status"] for f in prv.get("findings", [])}
        again = [f["id"] for f in cur.get("findings", []) if f["status"] == "OPEN" and pm.get(f["id"]) == "RESOLVED"]
        pairs.append({"id": r["id"], "fixed": sum(len(x["fix"]) for x in ch["rows"]),
                      "new": sum(len(x["added"]) for x in ch["rows"]),
                      "newdev": sum(len(x["newdev"]) for x in ch["rows"]), "again": again})
    # the selection of the checks changed between two runs: values before and after are not directly comparable
    import selection  # n8watch
    offs = {r["id"]: selection.off_ids(data_of(r["id"])) for r in runs}
    for a, r in zip([None] + runs[:-1], runs):
        r["n_active"] = r["cov_total"] - len(selection.MANUAL) - len(offs[r["id"]]) if r["cov_total"] else None
        less = sorted(offs[r["id"]] - offs[a["id"]]) if a else []
        more = sorted(offs[a["id"]] - offs[r["id"]]) if a else []
        r["sel"] = ", ".join([f"{x} off" for x in less] + [f"{x} on" for x in more])
        # checks that came with a new version of n8watch: they can raise the score although nothing changed in the network
        have = {i: {f["id"] for f in data_of(i).get("findings", [])} for i in ((a["id"], r["id"]) if a else ())}
        fresh = sorted(have[r["id"]] - have[a["id"]]) if a and have[a["id"]] else []
        if fresh:
            r["sel"] = ", ".join(x for x in (f"{len(fresh)} new check{'s' if len(fresh) > 1 else ''} in n8watch: "
                                             + (f"{fresh[0]} to {fresh[-1][-3:]}" if len(fresh) > 2 else ", ".join(fresh)), r["sel"]) if x)
    st_run: dict = {}                                 # a check that did not run says nothing: neither fixed nor better
    for row in con.execute("SELECT f.run_id, f.fid, f.status FROM findings f JOIN runs r ON r.id=f.run_id WHERE r.profile=?", (profile,)):
        st_run.setdefault(row["run_id"], {})[row["fid"]] = row["status"]
    ran = ("OPEN", "REVIEW", "RESOLVED", "INFO")
    # mean time to fix: per (finding, device) from first affected to the first full run without it (device seen)
    seen = {}
    for row in con.execute("SELECT h.run_id, h.device FROM run_hosts h JOIN runs r ON r.id=h.run_id WHERE r.profile=?", (profile,)):
        seen.setdefault(row["run_id"], set()).add(row["device"])
    aff = {}
    for row in con.execute("SELECT a.run_id, a.fid, a.device FROM affected a JOIN runs r ON r.id=a.run_id WHERE r.profile=?",
                           (profile,)):
        aff.setdefault(row["run_id"], set()).add((row["fid"], row["device"]))
    start, durs = {}, []
    for r in allfull:
        cur = aff.get(r["id"], set())
        t = _dt(r["started"])
        for k in cur:
            start.setdefault(k, t)
        for k in [k for k in start if k not in cur and st_run.get(r["id"], {}).get(k[0]) in ran]:
            if k[1] in seen.get(r["id"], set()) or k[1] == "domain" or k[1].startswith("x:"):
                if not since or (t and t >= since):
                    durs.append((t - start[k]).days)
                del start[k]
    mttf = round(sum(durs) / len(durs)) if durs else None
    # device numbers
    first_runs = {row["first_run"]: row["n"] for row in con.execute("SELECT first_run, COUNT(*) n FROM devices GROUP BY first_run")}
    newdev = [first_runs.get(i, 0) for i in ids]
    if ids and ids[0] == allfull[0]["id"]:
        newdev[0] = 0                                  # the very first run: everything is "new"
    # failed / incomplete runs
    issues = []
    for r in runs:
        d = data_of(r["id"])
        r["issue"] = d.get("error") or (f"{len(d.get('incomplete') or {})} steps incomplete" if d.get("incomplete") else "")
        issues.append(bool(r["issue"]))
    acc = {k: v for k, v in (mstatus or {}).items() if (v or {}).get("status") == "accepted"}
    soon = [k for k, v in acc.items() if v.get("due") and v["due"] <= (today + timedelta(days=14)).strftime("%Y-%m-%d")]
    f0, f1 = runs[0], runs[-1]
    g, red, mut = "#56e0bf", "#ff8a96", "#8a97ad"

    def d_(a, b, good_down=True, unit=""):
        x = a - b
        if not x:
            return "±0" + unit, mut
        return (f"{x:+d}{unit}", (g if (x < 0) == good_down else red))

    kp = []
    d, c = d_(f1["exposure"], f0["exposure"])
    kp.append(dict(v=f1["exposure"], l="Exposure score", d=f"{d} since {_dt(f0['started']):%d %b}", dc=c, color="#ff9d3c",
                   spark=spark([r["exposure"] for r in runs])))
    d, c = d_(f1["n_open"], f0["n_open"])
    kp.append(dict(v=f1["n_open"], l="Open findings", d=f"{d} ({f0['n_open']} → {f1['n_open']})", dc=c, color="#ff465a",
                   spark=spark([r["n_open"] for r in runs])))
    d, c = d_(f1["entries"], f0["entries"])
    pct = f" ({(f1['entries'] - f0['entries']) / f0['entries'] * 100:+.0f} %)" if f0["entries"] else ""
    kp.append(dict(v=f1["entries"], l="Affected entries (open + review)", d=d + pct, dc=c, color="#ff465a",
                   spark=spark([r["entries"] for r in runs])))
    fx = sum(p["fixed"] for p in pairs)
    kp.append(dict(v=fx, l="Entries fixed", d=f"Ø {fx / max(len(runs) - 1, 1):.0f} per run", dc=g if fx else mut, color="#56e0bf",
                   spark=spark([p["fixed"] for p in pairs])))
    nw = sum(p["new"] for p in pairs)
    kp.append(dict(v=nw, l="Newly affected", d=f"+{sum(p['newdev'] for p in pairs)} on new devices", dc=red if nw else mut,
                   color="#ff9d3c", spark=spark([p["new"] for p in pairs])))
    kp.append(dict(v=f"{mttf} d" if mttf is not None else "–", l="Mean time to fix", d=f"{len(durs)} fixes measured" if durs
                   else "no fix measured yet", dc=mut, color="#d8e2f0", spark=spark([0, 0])))
    cv1 = round(f1["cov_checked"] / max(f1["cov_total"], 1) * 100)
    cv0 = round(f0["cov_checked"] / max(f0["cov_total"], 1) * 100)
    d, c = d_(cv1, cv0, good_down=False, unit=" pts")
    kp.append(dict(v=f"{cv1} %", l="Coverage (checks run)", d=d, dc=c, color="#56e0bf",
                   spark=spark([r["cov_checked"] / max(r["cov_total"], 1) for r in runs])))
    d, c = d_(f1["n_hosts"], f0["n_hosts"], good_down=False)
    kp.append(dict(v=f1["n_hosts"], l="Devices", d=f"{d} since {_dt(f0['started']):%d %b}", dc=mut, color="#d8e2f0",
                   spark=spark([r["n_hosts"] for r in runs])))
    kp.append(dict(v=sum(newdev), l="New devices", d=f"{newdev[-1]} in the last run", dc=mut, color="#57b8ff", spark=spark(newdev)))
    ag = pairs[-1]["again"]
    kp.append(dict(v=sum(len(p["again"]) for p in pairs), l="Findings open again", d=(", ".join(ag[:3]) + (" …" if len(ag) > 3 else ""))
                   or "none in the last run", dc=red if ag else mut, color="#ff465a", spark=spark([len(p["again"]) for p in pairs])))
    kp.append(dict(v=len(acc), l="Accepted risks (fixes)", d=f"{len(soon)} expire within 14 days" if soon else "none expiring soon",
                   dc="#ff9d3c" if soon else mut, color="#a9b6c9", spark=spark([0, 0])))
    kp.append(dict(v=f"{len(runs) - sum(issues)} / {len(runs)}", l="Full runs without problems",
                   d=f"{sum(issues)} with errors or gaps" if any(issues) else "all complete", dc="#ff9d3c" if any(issues) else g,
                   color="#56e0bf", spark=spark([0 if i else 1 for i in issues])))
    # movers: per finding, affected entries first vs last run
    na0 = {row["fid"]: (row["n_affected"], row["status"]) for row in con.execute(
        "SELECT fid, n_affected, status FROM findings WHERE run_id=?", (f0["id"],))}
    na1 = {row["fid"]: (row["n_affected"], row["status"]) for row in con.execute(
        "SELECT fid, n_affected, status FROM findings WHERE run_id=?", (f1["id"],))}
    mv = []
    for fid in set(na0) | set(na1):
        a0 = na0.get(fid, (0, None))[0] if na0.get(fid, (0, None))[1] in ("OPEN", "REVIEW") else 0
        a1 = na1.get(fid, (0, None))[0] if na1.get(fid, (0, None))[1] in ("OPEN", "REVIEW") else 0
        if a0 != a1 and na0.get(fid, (0, None))[1] in ran and na1.get(fid, (0, None))[1] in ran:
            mv.append((fid, a0 or 0, a1 or 0))
    better = sorted([m for m in mv if m[2] < m[1]], key=lambda m: m[2] - m[1])[:4]
    worse = sorted([m for m in mv if m[2] > m[1]], key=lambda m: m[1] - m[2])[:4]
    # longest open: consecutive full runs with OPEN up to the latest
    st_by = {}
    for row in con.execute("SELECT f.run_id, f.fid, f.status FROM findings f JOIN runs r ON r.id=f.run_id WHERE r.profile=?", (profile,)):
        st_by.setdefault(row["fid"], {})[row["run_id"]] = row["status"]
    longest = []
    for fid, m in st_by.items():
        if m.get(allfull[-1]["id"]) != "OPEN":
            continue
        k = len(allfull) - 1
        while k > 0 and m.get(allfull[k - 1]["id"]) == "OPEN":
            k -= 1
        longest.append((fid, (last - _dt(allfull[k]["started"])).days))
    longest = sorted(longest, key=lambda x: -x[1])[:4]
    # fix markers: mitigations marked done with a date in the period
    marks = []
    for mid, v in (mstatus or {}).items():
        dd = _dt((v or {}).get("date")) if (v or {}).get("status") == "done" else None
        if dd and (not since or dd >= since):
            marks.append((mid, dd))
    return {"label": label, "runs": runs, "pairs": pairs, "kpis": kp, "better": better, "worse": worse, "longest": longest,
            "marks": marks, "selchg": [r for r in runs if r["sel"]], "first": f0, "last": f1, "since": since}


def chart_exposure(runs: list, marks: list) -> str:
    from markupsafe import escape
    W, H, L, T, B = 1000, 260, 40, 20, 40
    n = len(runs)

    def x(i):
        return L + 20 + (W - L - 40) * (i / (n - 1) if n > 1 else 0.5)

    def y(v):
        return T + (H - T - B) * (1 - (v or 0) / 100)
    o = [f'<svg viewBox="0 0 {W} {H}" style="width:100%;height:auto" role="img" aria-label="Exposure score per run">',
         f'<rect x="{L}" y="{y(100):.0f}" width="{W - L - 10}" height="{y(75) - y(100):.0f}" fill="rgba(255,70,90,.05)"></rect>']
    for v in (0, 25, 50, 75, 100):
        o.append(f'<line x1="{L}" x2="{W - 10}" y1="{y(v):.1f}" y2="{y(v):.1f}" stroke="#1d2840"></line>'
                 f'<text x="{L - 8}" y="{y(v) + 4:.1f}" fill="#7d8ba1" font-family="JetBrains Mono,monospace" font-size="11" text-anchor="end">{v}</text>')
    groups = {}
    for i, r in enumerate(runs):
        for g in (r.get("score") or {}).get("groups", []):
            groups.setdefault(g["key"], (g["name"], []))[1].append((i, g.get("score")))
    for k, (name, pts) in groups.items():
        p = " ".join(f"{x(i):.1f},{y(v):.1f}" for i, v in pts if v is not None)
        o.append(f'<polyline points="{p}" fill="none" stroke="{GROUP_COLOR.get(k, "#76859e")}" stroke-width="1.8" '
                 f'stroke-dasharray="5 4"><title>{escape(name)}</title></polyline>')
    o.append('<polyline points="' + " ".join(f"{x(i):.1f},{y(r['exposure']):.1f}" for i, r in enumerate(runs))
             + '" fill="none" stroke="#ff9d3c" stroke-width="3"></polyline>')
    for i, r in enumerate(runs):                       # dashed line: the selection of the checks changed here
        if i and r.get("sel"):
            xm = (x(i - 1) + x(i)) / 2
            o.append(f'<line x1="{xm:.1f}" x2="{xm:.1f}" y1="{T}" y2="{H - B}" stroke="#ffd23f" stroke-width="1.5" stroke-dasharray="4 4">'
                     f'<title>selection of the checks changed: {escape(r["sel"])}</title></line>')
    step = max(1, n // 8)
    for i, r in enumerate(runs):
        d = _dt(r["started"])
        o.append(f'<a href="/report/{escape(r["id"])}"><circle cx="{x(i):.1f}" cy="{y(r["exposure"]):.1f}" r="5" fill="#ff9d3c" '
                 f'stroke="#0a0e16" stroke-width="2"><title>{d:%d %b %Y %H:%M} – {r["exposure"]} ({escape(r["band"])})</title></circle></a>')
        if i % step == 0 or i == n - 1:
            o.append(f'<text x="{x(i):.1f}" y="{H - 14}" fill="#7d8ba1" font-family="JetBrains Mono,monospace" font-size="11" '
                     f'text-anchor="middle">{d:%d %b}</text>')
    if runs:
        o.append(f'<text x="{x(0):.1f}" y="{y(runs[0]["exposure"]) - 10:.1f}" fill="#d8e2f0" font-family="JetBrains Mono,monospace" '
                 f'font-size="11" text-anchor="middle">{runs[0]["exposure"]}</text>')
        o.append(f'<text x="{x(n - 1):.1f}" y="{y(runs[-1]["exposure"]) - 10:.1f}" fill="#d8e2f0" font-family="JetBrains Mono,monospace" '
                 f'font-size="11" text-anchor="middle">{runs[-1]["exposure"]}</text>')
    t0, t1 = _dt(runs[0]["started"]), _dt(runs[-1]["started"])
    for mid, dd in marks:
        if t0 and t1 and t1 > t0:
            xx = x(0) + (x(n - 1) - x(0)) * max(0, min(1, (dd - t0) / (t1 - t0)))
            o.append(f'<path d="M{xx - 6:.1f} {H - B + 8} l6 -9 l6 9 z" fill="#57b8ff"><title>{escape(mid)} done {dd:%d %b}</title></path>')
    o.append("</svg>")
    return "".join(o)


def chart_entries(runs: list) -> str:
    W, H, L, B = 640, 190, 34, 36
    n = len(runs)
    mx = max([r["e_open"] + r["e_review"] + r["e_info"] for r in runs] + [1])
    bw = min(46, (W - L - 10) / max(n, 1) * 0.65)
    o = [f'<svg viewBox="0 0 {W} {H}" style="width:100%;height:auto" role="img" aria-label="Affected entries per run">']
    for frac in (0, .5, 1):
        yy = 14 + (H - B - 14) * (1 - frac)
        o.append(f'<line x1="{L}" x2="{W - 6}" y1="{yy:.1f}" y2="{yy:.1f}" stroke="#1d2840"></line>'
                 f'<text x="{L - 6}" y="{yy + 4:.1f}" fill="#7d8ba1" font-family="JetBrains Mono,monospace" font-size="10" text-anchor="end">{round(mx * frac)}</text>')
    for i, r in enumerate(runs):
        cx = L + 10 + (W - L - 20) * ((i + .5) / n)
        base = H - B
        for val, col in ((r["e_info"], "#57b8ff"), (r["e_review"], "#ff9d3c"), (r["e_open"], "#ff465a")):
            h = (H - B - 14) * val / mx
            o.append(f'<rect x="{cx - bw / 2:.1f}" y="{base - h:.1f}" width="{bw:.1f}" height="{h:.1f}" fill="{col}"></rect>')
            base -= h
        if n <= 10 or i % max(1, n // 8) == 0 or i == n - 1:
            o.append(f'<text x="{cx:.1f}" y="{H - 16}" fill="#7d8ba1" font-family="JetBrains Mono,monospace" font-size="10" '
                     f'text-anchor="middle">{_dt(r["started"]):%d %b}</text>')
    o.append("</svg>")
    return "".join(o)
