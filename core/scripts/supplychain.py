"""Software inventory of the scanner with integrity checks (SEC-015/037).

`n8watch.py inventory` writes a CycloneDX 1.6 SBOM of what is actually installed on this machine – n8watch itself,
the apt packages of the external tools (with `dpkg --verify`: installed files unchanged against the package),
RelayInformer (commit, git tree and lock hashes against references/tool-pins.yaml), uv and the Python packages
n8watch imports. Every run stores the short form (versions) in result.json.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PINS = ROOT / "references" / "tool-pins.yaml"


def _run(cmd: list[str], timeout: int = 120) -> tuple[int, str]:
    import collectors as C
    exe = C.tool_path(cmd[0])
    if not exe:
        return 127, ""
    try:
        p = subprocess.run([exe, *cmd[1:]], capture_output=True, text=True, timeout=timeout, env=C.tool_env())
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as ex:
        return 1, str(ex)


def pins() -> dict:
    import yaml
    return yaml.safe_load(PINS.read_text(encoding="utf-8")) if PINS.exists() else {}


def tree_sha256(folder: Path, skip=(".git", "__pycache__", ".venv")) -> str:
    """Content hash of a folder (paths + file contents), independent of timestamps."""
    h = hashlib.sha256()
    for p in sorted(folder.rglob("*")):
        if any(part in skip for part in p.relative_to(folder).parts) or not p.is_file() or p.is_symlink():
            continue
        h.update(str(p.relative_to(folder)).encode() + b"\0")
        h.update(hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def apt(pkgs: list[str], verify: bool = True) -> list[dict]:
    out = []
    for name in pkgs:
        rc, txt = _run(["dpkg-query", "-W", "-f", "${Version}\t${Architecture}\t${db:Status-Abbrev}", name])
        if rc != 0 or not txt.strip() or not txt.split("\t")[2].startswith("ii"):
            out.append({"name": name, "source": "apt", "status": "missing"})
            continue
        ver, arch = txt.split("\t")[:2]
        c = {"name": name, "version": ver, "source": "apt", "arch": arch,
             "purl": f"pkg:deb/debian/{name}@{ver}?arch={arch}", "status": "installed"}
        if verify:
            rc, vtxt = _run(["dpkg", "--verify", name], timeout=300)
            # "??5…" = content changed; "missing" counts too, except documentation that minimal images leave out
            # (dpkg path-exclude for /usr/share/doc, man, locale); a conffile the admin edited ("c") is fine
            changed = []
            for ln in vtxt.splitlines():
                parts = ln.split()
                if not parts or ln.strip().endswith(".pyc"):
                    continue
                path = parts[-1]
                if parts[0] == "missing" and path.startswith(("/usr/share/doc/", "/usr/share/man/", "/usr/share/locale/")):
                    continue
                if len(parts) >= 3 and parts[1] == "c":
                    continue
                changed.append(ln.strip())
            c["integrity"] = "verified (dpkg --verify: files unchanged)" if not changed else "MODIFIED"
            if changed:
                c["changed_files"] = changed[:20]
        out.append(c)
    return out


def git_head(repo: Path) -> str:
    """Commit of a checkout read from .git directly – without running git (git as root in a folder another user
    owns could execute that user's hooks/config, which is why git itself refuses)."""
    g = repo / ".git"
    try:
        head = (g / "HEAD").read_text().strip()
        if not head.startswith("ref: "):
            return head
        ref = head[5:]
        if (g / ref).exists():
            return (g / ref).read_text().strip()
        for line in (g / "packed-refs").read_text().splitlines():
            if line.endswith(" " + ref):
                return line.split()[0]
    except OSError:
        pass
    return ""


def protected(path: Path) -> str:
    """'' if root-owned incl. parents and not writable by others, else the first problem."""
    import trust
    bad = trust.problems(path, tree=True) if os.geteuid() == 0 else []
    return bad[0] if bad else ""


def relayinformer(cfg: dict, pin: dict) -> dict:
    d = Path((cfg.get("mssql_epa") or {}).get("relayinformer_dir") or "/opt/RelayInformer/Python").parent
    c = {"name": "RelayInformer", "source": pin.get("repo", ""), "status": "missing"}
    if not (d / ".git").exists():
        return c
    commit = git_head(d)
    bad = protected(d)
    if bad:      # do not run git in a folder another user controls
        return {**c, "status": "installed", "version": commit[:12] or "?", "commit": commit,
                "integrity": f"NOT PROTECTED ({bad}) – reinstall with install.sh"}
    rc2, tree = _run(["git", "-C", str(d), "rev-parse", "HEAD^{tree}"])
    tree = tree.strip() if rc2 == 0 else ""
    files = {f: hashlib.sha256((d / f).read_bytes()).hexdigest() if (d / f).exists() else "" for f in pin.get("files", {})}
    _rc, diff = _run(["git", "-C", str(d), "status", "--porcelain", "--untracked-files=no"])
    changed = [ln[3:] for ln in diff.splitlines() if ln.strip()]
    expected_patch = {"Python/relayinformer/informers/MssqlInformer.py"}    # scripts/patch-relayinformer.sh
    ok = commit == pin.get("commit") and tree == pin.get("tree") and files == pin.get("files", {}) \
        and set(changed) <= expected_patch
    venv = d / "Python" / ".venv"
    pkgs = sorted(p.name[:-len(".dist-info")] for p in venv.glob("lib/python*/site-packages/*.dist-info"))
    c.update(status="installed", version=commit[:12], commit=commit, tree=tree, files=files, local_changes=changed,
             purl=f"pkg:github/zyn3rgy/RelayInformer@{commit}", python_packages=pkgs,
             integrity="verified (commit, tree, lock hashes = pins)" if ok else "MISMATCH against references/tool-pins.yaml")
    return c


def uv_tool(pin: dict) -> dict:
    exe = Path("/opt/n8watch-tools/uv/bin/uv")
    if not exe.exists():
        return {"name": "uv", "source": "pypi", "status": "missing"}
    rc, txt = _run([str(exe), "--version"])
    ver = txt.split()[1] if rc == 0 and len(txt.split()) > 1 else "?"
    return {"name": "uv", "version": ver, "source": "pypi (hash-pinned wheel)", "purl": f"pkg:pypi/uv@{ver}",
            "status": "installed", "integrity": "verified (pinned version)" if ver == str(pin.get("version")) else "MISMATCH"}


def python_libs() -> list[dict]:
    from importlib import metadata
    out = []
    for dist in ("PyYAML", "ldap3", "impacket", "cryptography"):
        try:
            d = metadata.distribution(dist)
            v = d.version
            loc = str(Path(d.locate_file("")).resolve())
            apt_owned = loc.startswith("/usr/lib/python3")          # Debian/Kali packages live there
            out.append({"name": dist, "version": v, "source": "python", "purl": f"pkg:pypi/{dist.lower()}@{v}",
                        "status": "installed", "location": loc,
                        "integrity": "from apt package" if apt_owned else f"NOT FROM APT ({loc}) – pip/manual install"})
        except metadata.PackageNotFoundError:
            out.append({"name": dist, "source": "python", "status": "missing"})
    return out


def n8watch_self() -> dict:
    commit = git_head(ROOT) if (ROOT / ".git").exists() else ""
    c = {"name": "n8watch", "version": commit[:12] or "unknown", "source": str(ROOT),
         "content_sha256": tree_sha256(ROOT), "status": "installed"}
    bad = protected(ROOT)
    c["integrity"] = f"NOT PROTECTED ({bad}) – install to /opt/n8watch" if bad else "protected (root-owned path)"
    return c


def collect(cfg: dict, verify: bool = True) -> list[dict]:
    p = pins()
    return [n8watch_self(), *apt(p.get("apt") or [], verify), relayinformer(cfg, p.get("relayinformer") or {}),
            uv_tool(p.get("uv") or {}), *python_libs()]


def short(cfg: dict) -> dict:
    """For result.json of every run: which versions did this run use."""
    return {c["name"]: c.get("version", c["status"]) for c in collect(cfg, verify=False)}


def cyclonedx(comps: list[dict]) -> dict:
    def comp(c):
        props = [{"name": f"n8watch:{k}", "value": json.dumps(v) if not isinstance(v, str) else v}
                 for k, v in c.items() if k not in ("name", "version", "purl")]
        d = {"type": "library" if c.get("source") == "python" else "application", "name": c["name"],
             "version": c.get("version", ""), "properties": props}
        if c.get("purl"):
            d["purl"] = c["purl"]
        if c.get("content_sha256"):
            d["hashes"] = [{"alg": "SHA-256", "content": c["content_sha256"]}]
        return d
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                         "component": {"type": "application", "name": f"n8watch scanner @ {os.uname().nodename}"},
                         "tools": {"components": [{"type": "application", "name": "n8watch inventory"}]}},
            "components": [comp(c) for c in comps]}


def verdict(comps: list[dict]) -> int:
    """0 = everything present and verified, 1 = an integrity check failed, 2 = something is missing."""
    if any(str(c.get("integrity", "")).startswith(("MODIFIED", "MISMATCH", "NOT PROTECTED", "NOT FROM APT")) for c in comps):
        return 1
    if any(c["status"] == "missing" for c in comps if c["name"] not in ("RelayInformer", "uv")):
        return 2
    return 0
