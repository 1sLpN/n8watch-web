#!/usr/bin/env python3
"""Stand-in for n8watch.py in the self-test: 'run --only … --target …' or 'run --checks … --label …' writes a re-check result like n8watch would.
Every target answers with SMB signing enforced (the fix worked), except addresses ending in .199 (unreachable)."""
import json
import os
import sys
import time
from pathlib import Path

args = sys.argv[1:]
if "--config" in args:
    i = args.index("--config")
    args = args[:i] + args[i + 2:]
assert args[0] == "run", args

def opt(name):
    """Values after an option, up to the next one."""
    vals = []
    for a in args[args.index(name) + 1:] if name in args else []:
        if a.startswith("--"):
            break
        vals.append(a)
    return vals


sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "core" / "scripts"))
import selection  # noqa: E402  (n8watch)
steps, checks, label = opt("--only"), opt("--checks"), " ".join(opt("--label"))
targets = opt("--target")
if checks:
    steps = selection.steps(checks, hosts=bool(targets))
runs = Path(os.environ["FAKE_RUNS"])
fulls = [json.loads(p.joinpath("result.json").read_text()) for p in sorted(x for x in runs.iterdir() if x.name.endswith("_full"))]
base = fulls[-1]
smb: dict = {}
for r in fulls:                                   # a device answers with its own name, also if the last full run missed it
    smb.update((r.get("nxc") or {}).get("smb") or {})
live = [t for t in targets or base.get("live") or [] if not t.endswith(".199")]
print(f"[*] steps: {', '.join(steps)} · targets: {', '.join(targets)}", flush=True)
if os.environ.get("FAKE_CHILD"):      # AUD-003: a tool in its own session plus a secret in the runtime folder
    import subprocess
    rt = Path(os.environ["FAKE_RT"]) / "run-fake01"
    rt.mkdir(mode=0o700)
    (rt / "pw").write_text("secret")
    c = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)"], start_new_session=True)
    Path(os.environ["FAKE_CHILD"]).write_text(str(c.pid))
    time.sleep(600)
time.sleep(float(os.environ.get("FAKE_SLEEP", "0")))
res = {"profile": "test", "started": time.strftime("%Y-%m-%dT%H:%M:%S+01:00"), "steps": steps, "targets": targets,
       "live": live, "hosts": {}, "have_creds": True,
       "nxc": {"smb": {ip: {**smb.get(ip, {"name": ""}), "signing": "True"} for ip in live}},
       "findings": [{"id": f["id"], "status": "NOT_CHECKED", "affected": [], "note": "", "method": ""} for f in base["findings"]]}
sel = selection.for_run({"output_dir": str(runs.parent)}, [f["id"] for f in res["findings"]], checks or None, label)
for f in res["findings"]:
    if f["id"] == "NWATCH-001" and "smb" in steps:
        f["status"] = "RESOLVED"
    if f["id"] == "NWATCH-010" and "ldap" in steps:            # still there: the domain has one privileged account
        f["status"], f["affected"] = "OPEN", ["DEMO\\svc-old"]
selection.apply(res["findings"], sel)
res["selection"] = sel
rd = runs / (time.strftime("%Y%m%d-%H%M%S") + "_test")
n = 2
while rd.exists():
    rd = runs / (time.strftime("%Y%m%d-%H%M%S") + f"-{n}_test")
    n += 1
rd.mkdir()
# what the real core prints (with colours): the header line "Output <run folder>" at the start, "Result <file>" at the end
style = os.environ.get("FAKE_OUT", "core")
print(f"  \033[2mOutput   \033[0m {rd}", flush=True)
(rd / "result.json").write_text(json.dumps(res))
if style == "core":
    print(f"  \033[2mRaw data\033[0m {rd / 'raw'}\n  \033[2mResult  \033[0m {rd / 'result.json'}", flush=True)
elif style == "legacy":
    print(f"result:     {rd / 'result.json'}", flush=True)
