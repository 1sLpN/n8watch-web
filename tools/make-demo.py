#!/usr/bin/env python3
"""Build demo runs (result.json) from the n8watch self-test data – no network, no root, no real data.

  python3 tools/make-demo.py --n8watch core --out ~/n8web-demo     (default: core/ of this repository)

Runs the n8watch self-test with report.render() replaced, takes the four runs it builds (two older ones,
the previous and the current one) and adds two more variations. The result looks like <output_dir>/runs/.
"""
from __future__ import annotations

import argparse
import contextlib
import copy
import io
import json
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def core_dir(arg: str, repo: Path) -> Path:
    """The n8watch core folder: absolute, relative to the current folder, or relative to this repository –
    so "--n8watch core" works from any folder."""
    p = Path(arg).expanduser()
    cands = [p] if p.is_absolute() else [Path.cwd() / p, repo / p]
    for c in cands:
        if (c / "scripts" / "report.py").is_file():
            return c.resolve()
    raise SystemExit(f"[-] no n8watch core at {arg} (looked in: {', '.join(str(c) for c in cands)}) – "
                     "pass the core folder, e.g. --n8watch core in the repository or --n8watch /opt/n8watch")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n8watch", default="core", help="n8watch core folder (default: core/ of this repository)")
    ap.add_argument("--out", help="target folder (runs/ is created inside); default: a new private folder")
    a = ap.parse_args()
    a.out = a.out or tempfile.mkdtemp(prefix="n8web-demo-")
    root = core_dir(a.n8watch, REPO)
    sys.path.insert(0, str(root / "scripts"))
    sys.path.insert(0, str(root / "tests"))
    import report      # noqa: E402  (n8watch)
    import selftest    # noqa: E402  (n8watch)

    got: dict = {}

    def capture(cur, catalog, prev, period, cfg, **kw):
        if got or kw.get("live"):          # only the self-test's normal report call
            return "<html></html>"
        got.update(cur=copy.deepcopy(cur), prev=copy.deepcopy(prev), older=copy.deepcopy(kw.get("history") or []))
        return "<html></html>"

    report.render = capture
    old_argv = sys.argv
    sys.argv = ["selftest", "--html", "/dev/null"]
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            selftest.main()
    finally:
        sys.argv = old_argv
    if not got:
        print("[-] the n8watch self-test did not produce a run")
        return 1

    runs = got["older"] + [got["prev"], got["cur"]]
    # two more runs after the current one: something gets fixed, something new shows up
    nxt = copy.deepcopy(got["cur"])
    nxt["started"] = "2026-12-13T01:00:00+01:00"
    for f in nxt["findings"]:
        if f["id"] == "NWATCH-001" and len(f["affected"]) > 1:
            f["affected"] = f["affected"][1:]
        if f["id"] == "NWATCH-016":
            f["status"], f["affected"] = "RESOLVED", []
    last = copy.deepcopy(nxt)
    last["started"] = "2026-12-14T01:00:00+01:00"
    for f in last["findings"]:
        if f["id"] == "NWATCH-015" and f["affected"]:
            f["affected"] = sorted(set(f["affected"] + ["10.80.0.77:23"]))
    last.setdefault("hosts", {})["10.80.0.77"] = {"status": "up", "ports": {"23/tcp": {"state": "open", "service": "telnet"}}}
    last["live"] = sorted(set(last.get("live") or []) | {"10.80.0.77"})
    runs += [nxt, last]

    for i, r in enumerate(runs):
        _fleet(r, i)

    out = Path(a.out).expanduser() / "runs"
    out.mkdir(parents=True, exist_ok=True)
    for r in runs:
        r.pop("inventory", None)          # inventory belongs to n8watch's own state, the importer derives it
        r["profile"] = "full"
        stamp = r["started"][:10].replace("-", "") + "-" + r["started"][11:19].replace(":", "")
        d = out / f"{stamp}_full"
        d.mkdir(exist_ok=True)
        (d / "result.json").write_text(json.dumps(r, indent=1, default=str), encoding="utf-8")
        print(f"[+] {d}")
    # a re-check after the last full run: FS-OLD SMBv1 off, PC-0122 signing on, PC-0123 still open, 10.30.0.199 unreachable
    rc = {"profile": "test", "started": "2026-12-14T14:58:00+01:00", "finished": "2026-12-14T15:01:00+01:00",
          "project": last.get("project", ""), "scanner": last.get("scanner", ""), "steps": ["smb"],
          "targets": ["10.71.0.44", "10.30.0.122", "10.30.0.123", "10.30.0.199"],
          "live": ["10.71.0.44", "10.30.0.122", "10.30.0.123"],
          "hosts": {}, "have_creds": True,
          "nxc": {"smb": {"10.71.0.44": {"name": "FS-OLD", "domain": "corp.local", "os": "Windows Server 2012 R2 Standard 9600",
                                         "signing": "True", "smbv1": "False"},
                          "10.30.0.122": {"name": "PC-0122", "domain": "corp.local", "os": "Windows 11 Pro 26100",
                                          "signing": "True", "smbv1": "False"},
                          "10.30.0.123": {"name": "PC-0123", "domain": "corp.local", "os": "Windows 11 Pro 26100",
                                          "signing": "False", "smbv1": "False"}}},
          "findings": [{"id": f["id"], "status": "NOT_CHECKED", "affected": [], "note": "step did not run in this run",
                        "method": "", "v": f.get("v", 1)} for f in last["findings"]]}
    for f in rc["findings"]:
        if f["id"] == "NWATCH-001":
            f.update(status="OPEN", affected=["10.30.0.123 (PC-0123)"], method="nxc smb banner (signing)", note="")
        if f["id"] == "NWATCH-002":
            f.update(status="RESOLVED", affected=[], method="nxc smb banner (SMBv1)", note="")
    d = out / "20261214-145800_test"
    d.mkdir(exist_ok=True)
    (d / "result.json").write_text(json.dumps(rc, indent=1), encoding="utf-8")
    print(f"[+] {d}  (re-check)")
    return 0


def _fleet(r: dict, i: int) -> None:
    """A few made-up Windows clients, so the device pages have something to show.
    Run i: clients PC-0101…PC-0124; signing gets enforced step by step; PC-0107 changes its IP (DHCP);
    PC-0125 appears in the last run."""
    smb = r.setdefault("nxc", {}).setdefault("smb", {})
    hosts = r.setdefault("hosts", {})
    live = set(r.get("live") or [])
    unsigned = []
    for n in range(1, 26):
        if n == 25 and i < 5:
            continue
        if n == 13 and i == 2:            # switched off during one run
            continue
        if n == 24 and i == 5:            # switched off during the latest full run (still unsigned – must keep counting)
            continue
        if n == 20 and i >= 4:            # gone for two runs (scrapped?)
            continue
        ip = f"10.30.0.{100 + n}" if not (n == 7 and i >= 3) else "10.30.0.207"
        name = f"PC-{100 + n:04d}"
        win = "Windows 11 Pro 26100" if n % 3 else "Windows 10 Pro 19045"
        signing = n <= 6 + i * 3          # more clients enforce signing each week
        smb[ip] = {"name": name, "domain": "corp.local", "os": win, "signing": str(signing), "smbv1": "False"}
        hosts[ip] = {"hostname": "", "status": "up", "mac": "", "vendor": "",
                     "ports": {"135/tcp": {"state": "open", "service": "msrpc", "product": ""},
                               "445/tcp": {"state": "open", "service": "microsoft-ds", "product": ""},
                               **({"3389/tcp": {"state": "open", "service": "ms-wbt-server", "product": ""}} if n % 4 == 0 else {})}}
        live.add(ip)
        if not signing:
            unsigned.append(f"{ip} ({name})")
    r["live"] = sorted(live)
    for f in r["findings"]:
        if f["id"] == "NWATCH-001":
            f["affected"] = sorted(set(f["affected"]) | set(unsigned))
            f["status"] = "OPEN" if f["affected"] else "RESOLVED"


if __name__ == "__main__":
    sys.exit(main())
