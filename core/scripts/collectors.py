"""Collectors: run the scanners and parse their output into a neutral data model.

All raw output is kept in <run>/raw/ so parser differences with new tool versions stay
traceable. No collector runs exploits, brute force or coercion.
"""
from __future__ import annotations

import atexit
import glob
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

import selection as S
import sysvol

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
IP_RE = r"(\d{1,3}(?:\.\d{1,3}){3})"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
NXC_NAMES = ("nxc", "netexec", "crackmapexec")
_PW_LOCK = threading.Lock()


def write_private(path: Path, text: str) -> None:
    """Write a file atomically and owner-only: temp file with O_EXCL|O_NOFOLLOW in the same folder, fsync, rename.
    A symlink planted under the target name is replaced, never followed."""
    import secrets as _s
    path = Path(path)
    tmp = path.with_name(f".{path.name}.{_s.token_hex(6)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def secret_file(folder: Path, secret: str) -> Path:
    """Secret in a file with a random name (0600, created exclusively, no symlink follow) – for tools that read a
    password from a file instead of the command line."""
    import secrets as _s
    folder.mkdir(mode=0o700, exist_ok=True)
    p = folder / (".s-" + _s.token_hex(16))
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(secret + "\n")
    return p


def auth_allowed(ip: str, cfg: dict, smb_banner: dict | None = None, member: bool = True) -> bool:
    """May the audit account authenticate to this host? Scopes are separate:
    scope.include = discovery/scan scope, scope.exclude = never touched, ad.auth_scope (+ ad.auth_scope_file) =
    the administratively maintained allowlist of hosts/networks where credentials may be used.
    - always inside the scan scope and never excluded;
    - the configured DC (ad.dc_ip) always;
    - every other host only if it is in the allowlist – without an allowlist no other host gets a logon.
      Exception: the MSSQL EPA check does not ask this function unless mssql_epa.only_allowlist is true – by default
      it logs on to every SQL instance in the scan scope;
    - additionally (ad.auth_members_only, default) the SMB banner must report the audit domain. The banner is
      unauthenticated, so it only ever narrows the allowlist, it never replaces it."""
    ad = cfg.get("ad") or {}
    sc = cfg.get("scope") or {}
    if not in_scope(ip, sc.get("include") or [], sc.get("exclude") or []):
        return False
    if cfg.get("_job_scope") and not in_scope(ip, cfg["_job_scope"], []):     # AUD-007: only the run's targets
        return False
    if ad.get("dc_ip") and ip == str(ad["dc_ip"]):
        return True
    if not ad.get("auth_scope") or not in_scope(ip, ad["auth_scope"], []):
        return False
    if member and ad.get("auth_members_only", True):
        dom = str(ad.get("domain") or "").lower()
        got = str(((smb_banner or {}).get(ip) or {}).get("domain") or "").lower()
        if not dom or not got or got not in (dom, dom.split(".")[0]):
            return False
    return True


TOOL_ENV_KEEP = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "HOME", "TERM", "TZ", "USER", "LOGNAME", "KRB5CCNAME",
                 "KRB5_CONFIG", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "http_proxy", "https_proxy", "no_proxy")


def tool_env(extra: dict | None = None) -> dict:
    """Environment for external tools: an allowlist of the current one (no PYTHONPATH, LD_PRELOAD …) + extras."""
    env = {k: v for k, v in os.environ.items() if k in TOOL_ENV_KEEP and k != "PATH"}
    env["PATH"] = tool_search_path()
    env["NO_COLOR"] = "1"
    return {**env, **(extra or {})}


RUNTIME_BASE = "/run/n8watch"
UNIT_RUNTIMES = ("discovery", "full", "report")     # RuntimeDirectory=n8watch/<name> of the timer units
MAX_OUTPUT = 64 * 1024 * 1024          # bytes per tool call kept in memory / on disk; more = call stopped


def runtime_base(cfg: dict | None = None) -> Path:
    return Path(((cfg or {}).get("paths") or {}).get("runtime") or RUNTIME_BASE)


def unit_runtime(base: Path) -> Path | None:
    """The RuntimeDirectory of the systemd unit this process runs in, if it is a folder directly below base.
    systemd removes it when that unit ends, so every unit has its own – never the shared base folder."""
    d = Path(os.environ.get("RUNTIME_DIRECTORY") or "/")
    return d if d.parent == base and d.name not in ("", ".", "..") else None


def make_runtime(cfg: dict | None = None, prefix: str = "run-") -> Path:
    """Private folder for everything secret during a run: password files, the NetExec work folder (its database
    stores credentials in cleartext), rpcclient auth file. As root: below /run/n8watch (tmpfs – never on disk,
    gone after a reboot), in a timer unit below its own /run/n8watch/<unit>; that folder root-owned 0700,
    no symlink. Otherwise a 0700 temp folder (tests)."""
    import tempfile
    base = runtime_base(cfg)
    base = unit_runtime(base) or base
    if os.geteuid() == 0 and base.parent.is_dir():
        base.mkdir(mode=0o700, exist_ok=True)
        st = os.lstat(base)
        import stat as _st
        if _st.S_ISLNK(st.st_mode) or not _st.S_ISDIR(st.st_mode) or st.st_uid != 0:
            raise SystemExit(f"[-] {base} is not a root-owned folder – refusing to put credentials there")
        os.chmod(base, 0o700)
        return Path(tempfile.mkdtemp(prefix=prefix, dir=base))
    shm = "/dev/shm" if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK) else None
    return Path(tempfile.mkdtemp(prefix="n8watch-" + prefix, dir=shm))


def purge_runtime(cfg: dict | None = None, prefix: str = "run-") -> list[str]:
    """Leftovers of runs that were killed hard (kill -9, power cut). Only called while holding the run lock."""
    base = runtime_base(cfg)
    out = []
    if os.geteuid() == 0:
        for b in (base, *(base / u for u in UNIT_RUNTIMES)):
            if b.is_symlink() or not b.is_dir():
                continue
            for d in b.glob(prefix + "*"):
                shutil.rmtree(d, ignore_errors=True)
                out.append(str(d))
    return out


class Runner:
    def __init__(self, raw_dir: Path, log, ui=None, runtime: Path | None = None):
        self.raw = raw_dir
        self.ui = ui
        self.secrets: list[str] = []        # every string in here is masked in logs, raw output and results
        self._log = log
        self.log = lambda m: log(self.redact(m))
        self.runtime = runtime or make_runtime()
        # NetExec creates a database with credentials (cleartext) and logs under $HOME/.nxc: HOME in the tmpfs folder
        self.nxc_home = self.runtime / "nxc-home"
        self.status: dict = {}              # per tool call: exit code, timeout, truncated, seconds
        self.calls: dict = {}               # per tool call: command line, start and end (evidence.py)
        self.max_output = MAX_OUTPUT
        self._procs: set = set()            # running tool calls: stopped before the runtime folder is removed
        # remove it on every way out (normal end, error, Ctrl+C, SIGTERM -> SystemExit)
        atexit.register(self.cleanup)

    def cleanup(self) -> None:
        """Stop every tool that still runs (own process groups), then remove the secrets (AUD-003)."""
        for p in list(getattr(self, "_procs", ())):
            self._kill(p)
        shutil.rmtree(self.runtime, ignore_errors=True)

    def add_secret(self, *values: str) -> None:
        for v in values:
            if v and v not in self.secrets:
                self.secrets.append(v)

    def redact(self, text: str, extra: list[str] | None = None) -> str:
        for sec in list(self.secrets) + list(extra or []):
            if sec and isinstance(text, str):
                text = text.replace(sec, "********")
        return text

    def _prepare(self, cmd: list[str], timeout: int, redact: list[str] | None) -> tuple[list[str], int, dict]:
        """Secure NetExec calls: own HOME, --timeout, hard upper limit, password as a file instead of an argument."""
        extra: dict = {}
        if Path(cmd[0]).name not in NXC_NAMES:
            return cmd, timeout, extra
        self.nxc_home.mkdir(mode=0o700, exist_ok=True)
        extra["HOME"] = str(self.nxc_home)
        extra["PYTHONUNBUFFERED"] = "1"   # otherwise buffered results are lost on abort/time limit
        # … still hangs on some hosts (CLOSE-WAIT, e.g. Samba on backup appliances): hard upper limit per call.
        if timeout == 7200 and getattr(self, "nxc_max", 0):
            timeout = self.nxc_max
        # without --timeout NetExec waits indefinitely for hosts that keep the connection open
        if (len(cmd) > 1 and "--timeout" not in cmd and getattr(self, "nxc_timeout", 0)
                and nxc_supports(cmd[0], cmd[1], "--timeout")):
            cmd = cmd + ["--timeout", str(self.nxc_timeout)]
        # never put the password on the command line (ps shows it to every local user): nxc also reads -p from a file
        if "-p" in cmd:
            i = cmd.index("-p")
            pw = cmd[i + 1] if i + 1 < len(cmd) else ""
            if pw and pw in (redact or []):
                with _PW_LOCK:            # one file per password and run, random name (no hash of the password)
                    pf = self._pwfiles.get(pw) if hasattr(self, "_pwfiles") else None
                    if not pf:
                        self._pwfiles = getattr(self, "_pwfiles", {})
                        pf = self._pwfiles[pw] = secret_file(self.nxc_home, pw)
                cmd = cmd[:i + 1] + [str(pf)] + cmd[i + 2:]
        return cmd, timeout, extra

    def _kill(self, p) -> None:
        """Stop the tool and everything it started (own process group): TERM, then KILL after 5 s."""
        import signal as _sig
        for sig, wait in ((_sig.SIGTERM, 5), (_sig.SIGKILL, 5)):
            try:
                os.killpg(p.pid, sig)
            except (ProcessLookupError, PermissionError):
                return
            try:
                p.wait(wait)
                return
            except subprocess.TimeoutExpired:
                continue

    def _exec(self, cmd: list[str], timeout: int, extra: dict, cwd, on_line=None,
              stdin_secret: str | None = None, name: str = "") -> tuple[str, bool, str]:
        """Runs a tool in its own process group (no controlling terminal). The output is read as a stream and
        capped at self.max_output; on timeout or overflow the whole process group is stopped. A secret is passed
        on stdin only (tools that ask with getpass read it from there) – never on the command line.
        Exit code, timeout and truncation are recorded in self.status[name]."""
        t0 = time.time()
        exe = tool_path(cmd[0])
        if not exe:
            why = UNTRUSTED_TOOLS.get(cmd[0], "not found")
            self.status[name or cmd[0]] = {"rc": None, "error": f"tool unavailable: {why}"}
            return f"[n8watch] tool {cmd[0]} unavailable ({why})", False, f"tool {cmd[0]} unavailable"
        cmd = [exe, *cmd[1:]]
        try:
            p = subprocess.Popen(cmd, stdin=subprocess.PIPE if stdin_secret is not None else subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=cwd, env=tool_env(extra),
                                 start_new_session=True)
        except (FileNotFoundError, PermissionError) as ex:
            self.status[name or cmd[0]] = {"rc": None, "error": f"not startable: {ex.strerror}"}
            return f"[n8watch] program not startable: {cmd[0]} ({ex.strerror})", False, f"program not startable: {cmd[0]}"
        self._procs.add(p)
        if stdin_secret is not None:
            try:
                p.stdin.write((stdin_secret + "\n").encode())
                p.stdin.close()
            except (BrokenPipeError, OSError):
                pass
        buf = bytearray()
        state = {"truncated": False}

        def reader():
            for line in iter(lambda: p.stdout.readline(1 << 16), b""):
                if len(buf) + len(line) > self.max_output:
                    state["truncated"] = True
                    self._kill(p)
                    break
                buf.extend(line)
                if on_line:
                    try:
                        on_line(line.decode("utf-8", "replace"))
                    except Exception:  # noqa: BLE001 – the display must never disturb the run
                        pass
            try:
                p.stdout.close()
            except OSError:
                pass
        th = threading.Thread(target=reader, daemon=True)
        th.start()
        timed_out = False
        try:
            p.wait(timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            self._kill(p)
        th.join(15)
        self._procs.discard(p)
        out = ANSI.sub("", buf.decode("utf-8", "replace"))
        st = {"rc": p.returncode, "seconds": round(time.time() - t0, 1)}
        note = ""
        if timed_out:
            st["timeout"] = True
            out += f"\n[n8watch] TIMEOUT after {timeout}s – process group stopped"
            note = f"Timeout after {timeout}s"
        if state["truncated"]:
            st["truncated"] = True
            out += f"\n[n8watch] OUTPUT LIMIT {self.max_output // 1048576} MiB reached – process group stopped"
            note = note or "output limit reached"
        self.status[name or Path(cmd[0]).name] = st
        return out, not (timed_out or state["truncated"]), note

    _NMAP_PHASE = {"Connect Scan": "port scan", "SYN Stealth Scan": "port scan", "UDP Scan": "UDP scan",
                   "Service scan": "versions", "Script Scan": "scripts", "NSE": "scripts", "Ping Scan": "ping",
                   "Parallel DNS": "DNS"}

    def _nmap_progress(self, line: str) -> None:
        """nmap --stats-every: "Stats: 0:12:03 elapsed; 40 hosts completed (230 up), 60 undergoing Service Scan"
        and "Service scan Timing: About 41.30% done; ETC: 17:02 (0:08:11 remaining)".
        """
        if len(line) > 300 or not ("hosts completed" in line or " Timing: About " in line):
            return                     # script output of a device, not a status line of nmap
        m = re.search(r"\b(\d{1,9}) hosts completed \((\d{1,9}) up\)", line)
        if m:
            self._np = {**getattr(self, "_np", {}), "done": m.group(1), "up": m.group(2)}
            mu = re.search(r"\d+ undergoing (.+?)\s*$", line)
            if mu:
                ph = next((v for k, v in self._NMAP_PHASE.items() if mu.group(1).lower().startswith(k.lower())), mu.group(1))
                if ph != self._np.get("phase"):   # new phase, no percentage yet
                    self._np.update(phase=ph, pct="", rest="")
        m = re.search(r"^(.+?) Timing: About ([\d.]+)% done(?:.*\((\d+:\d+:\d+) remaining\))?", line.strip())
        if m:
            ph = next((v for k, v in self._NMAP_PHASE.items() if m.group(1).startswith(k)), m.group(1))
            self._np = {**getattr(self, "_np", {}), "phase": ph, "pct": f"{float(m.group(2)):.0f} %",
                        "rest": m.group(3) or ""}
        n = getattr(self, "_np", {})
        if n:
            tot = getattr(self, "progress_total", 0)
            # nmap counts "up" only for the groups started so far – the total comes from n8watch
            txt = " · ".join(x for x in ((f"{n['done']}/{tot} hosts done" + (f" (batch {int(n['up']) - int(n['done'])})"
                                          if int(n['up']) > int(n['done']) else "")) if "done" in n and tot else
                                         f"{n['done']} hosts done" if "done" in n else "",
                                         f"{n.get('phase', '')} {n.get('pct', '')}".strip(),
                                         f"phase {n['rest']} left" if n.get("rest") else "") if x)
            self.ui.cmd_progress(txt)

    def _called(self, name: str, cmd: list[str], started: str, redact: list[str] | None) -> None:
        import evidence
        self.calls[name] = {"cmd": self.redact(evidence.show_cmd([self.redact(c, redact) for c in cmd], [str(self.runtime)]), redact),
                            "at": started, "end": now_iso()}

    def _show(self, cmd: list[str], redact: list[str] | None) -> str:
        # each argument on its own: shlex.join rewrites quotes, and the secret would no longer be found
        return self.redact(shlex.join([self.redact(c, redact) for c in cmd]), redact)

    def run(self, name: str, cmd: list[str], timeout: int = 7200, env: dict | None = None,
            redact: list[str] | None = None, cwd: str | Path | None = None, stdin_secret: str | None = None,
            ok_rc: tuple = (0,)) -> str:
        """Runs cmd, writes stdout+stderr to raw/<name>.txt (secrets masked), returns the text.
        The exit code is checked against ok_rc; anything else is recorded as a tool error."""
        self.add_secret(*(redact or []), *([stdin_secret] if stdin_secret else []))
        if stdin_secret and any(stdin_secret in c for c in cmd):
            raise ValueError("secret on the command line")      # programming error – never run it
        cmd, timeout, extra = self._prepare(cmd, timeout, redact)
        shown = self._show(cmd, redact)
        t0, started = time.time(), now_iso()
        if self.ui:
            self.ui.cmd_start(name, shown)
        else:
            self.log(f"$ {shown}")
        self._np = {}
        prog = self._nmap_progress if (Path(cmd[0]).name == "nmap" and "--stats-every" in cmd and self.ui) else None
        out, okay, note = self._exec(cmd, timeout, {**(env or {}), **extra}, cwd, prog, stdin_secret, name)
        rc = self.status.get(name, {}).get("rc")
        if okay and rc not in ok_rc:
            self.status[name]["error"] = f"exit code {rc}"
            note = f"exit code {rc}"
        if self.ui:
            self.ui.cmd_end(name, time.time() - t0, okay and rc in ok_rc, note)
        elif note:
            self.log(f"  ! {note}")
        self._called(name, cmd, started, redact)
        out = self.redact(out)
        write_private(self.raw / f"{name}.txt", out)
        return out

    def run_each(self, name: str, cmd: list[str], hosts: list[str], per_host: int = 120, workers: int = 16,
                 redact: list[str] | None = None) -> str:
        """Like run, but one call per host (placeholder {host} in cmd) with its own time limit, in parallel.
        A hanging host (Samba appliances …) costs at most per_host seconds and blocks nothing else.
        Outputs are joined; hosts that timed out are listed in self.timeouts[name]."""
        from concurrent.futures import ThreadPoolExecutor
        # only a whole argument is the placeholder – never a part of another one (a password may contain anything)
        many = [f"<{len(hosts)} hosts one by one>" if c == "{host}" else c for c in cmd]
        shown = self._show(many, redact)
        t0, started = time.time(), now_iso()
        if self.ui:
            self.ui.cmd_start(name, shown)
        else:
            self.log(f"$ {shown}")

        self.add_secret(*(redact or []))

        def one(h: str):
            c, t, extra = self._prepare([h if x == "{host}" else x for x in cmd], per_host, redact)
            return h, *self._exec(c, t, extra, None, name=f"{name}@{h}")

        outs, slow = [], []
        with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
            for h, out, okay, note in ex.map(one, hosts):
                outs.append(out)
                if not okay and note.startswith("Timeout"):
                    slow.append(h)
        self.timeouts = getattr(self, "timeouts", {})
        if slow:
            self.timeouts[name] = slow
        note = f"time limit ({per_host}s) hit on {', '.join(slow)}" if slow else ""
        if self.ui:
            self.ui.cmd_end(name, time.time() - t0, not slow, note)
        elif slow:
            self.log(f"  ! {note}")
        self._called(name, many, started, redact)
        out = self.redact("\n".join(outs))
        write_private(self.raw / f"{name}.txt", out)
        return out


TRUSTED_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/root/.local/bin"


def tool_search_path() -> str:
    """Where tools are looked up: the fixed system path (plus N8WATCH_TOOL_PATH, e.g. for the tests). The
    caller's PATH is never used – a folder a user controls could put its own 'nmap' first."""
    extra = os.environ.get("N8WATCH_TOOL_PATH", "")
    return f"{extra}:{TRUSTED_PATH}" if extra else TRUSTED_PATH


def tool_path(name: str) -> str | None:
    """Absolute path of an external tool. As root, the binary and every folder above it must be protected
    (root-owned, not writable by others) – otherwise the tool is treated as missing."""
    if os.path.isabs(name):
        p = name if os.access(name, os.X_OK) else None
    else:
        p = shutil.which(name, path=tool_search_path())
    if p and os.geteuid() == 0:
        import trust
        bad = trust.problems(p)
        if bad:
            UNTRUSTED_TOOLS[name] = bad[0]
            return None
    return p


UNTRUSTED_TOOLS: dict = {}


def which_any(*names: str) -> str | None:
    for n in names:
        p = tool_path(n)
        if p:
            return p
    return None


def nxc_bin() -> str | None:
    return which_any("nxc", "netexec", "crackmapexec")


_HELP_CACHE: dict = {}


def nxc_supports(nxc: str, proto: str, flag: str) -> bool:
    """Checks whether the installed NetExec version knows an option (from --help)."""
    key = (nxc, proto)
    if key not in _HELP_CACHE:
        try:
            import tempfile
            with tempfile.TemporaryDirectory(prefix="n8watch-nxc-") as home:
                p = subprocess.run([nxc, proto, "--help"], capture_output=True, text=True, timeout=60,
                                   env=tool_env({"HOME": home}))
            _HELP_CACHE[key] = (p.stdout or "") + (p.stderr or "")
        except (OSError, subprocess.TimeoutExpired):
            _HELP_CACHE[key] = ""
    return re.search(rf"(?<![\w-]){re.escape(flag)}(?![\w-])", _HELP_CACHE[key]) is not None


def certipy_bin() -> str | None:
    return which_any("certipy", "certipy-ad")


def top_tcp_ports(n: int) -> list[int]:
    """Top N TCP ports from nmap-services (by frequency)."""
    candidates = ["/usr/share/nmap/nmap-services", "/usr/local/share/nmap/nmap-services"]
    for path in candidates:
        if os.path.exists(path):
            rows = []
            for line in open(path, encoding="utf-8", errors="ignore"):
                if line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) >= 3 and parts[1].endswith("/tcp"):
                    try:
                        rows.append((float(parts[2]), int(parts[1].split("/")[0])))
                    except ValueError:
                        pass
            rows.sort(reverse=True)
            return [p for _, p in rows[:n]]
    return []


def in_scope(ip: str, include: list[str], exclude: list[str]) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if any(a in ipaddress.ip_network(e, strict=False) for e in exclude):
        return False
    return any(a in ipaddress.ip_network(i, strict=False) for i in include)


# ---------------------------------------------------------------------------
# Parsing untrusted tool output (devices on the network decide what ends up in it)
# ---------------------------------------------------------------------------
MAX_XML = 512 * 1024 * 1024       # nmap XML of a large full scan
MAX_XML_ELEMENTS = 20_000_000
MAX_JSON = 64 * 1024 * 1024
MAX_DEPTH = 64
_DOCTYPE_OK = re.compile(rb"<!DOCTYPE\s+[A-Za-z_][\w.-]*\s*>")


class UntrustedDataError(ValueError):
    pass


PARSE_ERRORS: list[str] = []      # refused or broken tool output of this run (goes into result.json)


def _xml_guard(raw: bytes, max_bytes: int = MAX_XML) -> None:
    """No DTD content, no entities, size limited. nmap writes a bare <!DOCTYPE nmaprun> – that is the only DOCTYPE
    form accepted (no internal subset, no SYSTEM/PUBLIC reference)."""
    if len(raw) > max_bytes:
        raise UntrustedDataError(f"XML larger than {max_bytes // 1048576} MiB")
    if b"<!ENTITY" in raw:
        raise UntrustedDataError("XML with ENTITY declaration refused")
    for m in re.finditer(rb"<!DOCTYPE", raw):
        if not _DOCTYPE_OK.match(raw, m.start()):
            raise UntrustedDataError("XML with DTD/external reference refused")


def parse_xml_limited(raw: bytes, max_bytes: int = MAX_XML, max_elements: int = MAX_XML_ELEMENTS,
                      max_depth: int = MAX_DEPTH):
    """ElementTree root of untrusted XML – after the guard; element count and nesting limited while parsing."""
    import io
    _xml_guard(raw, max_bytes)
    n = depth = 0
    root = None
    for ev, el in ET.iterparse(io.BytesIO(raw), events=("start", "end")):
        if ev == "start":
            n += 1
            depth += 1
            if root is None:
                root = el
            if n > max_elements:
                raise UntrustedDataError(f"XML with more than {max_elements} elements")
            if depth > max_depth:
                raise UntrustedDataError(f"XML nested deeper than {max_depth}")
        else:
            depth -= 1
    if root is None:
        raise UntrustedDataError("empty XML")
    return root


def json_depth(raw: bytes) -> int:
    """Maximum nesting of JSON text, counted outside strings – before json.loads, which would recurse."""
    depth = best = 0
    in_str = esc = False
    for c in raw:
        if in_str:
            if esc:
                esc = False
            elif c == 0x5C:
                esc = True
            elif c == 0x22:
                in_str = False
        elif c == 0x22:
            in_str = True
        elif c in (0x5B, 0x7B):
            depth += 1
            best = max(best, depth)
        elif c in (0x5D, 0x7D):
            depth -= 1
    return best


def load_json_limited(path, max_bytes: int = MAX_JSON, max_depth: int = MAX_DEPTH, expect=(dict, list)):
    """Untrusted JSON file -> object, or None if it is too large, too deep, invalid or of an unexpected type."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes or json_depth(raw) > max_depth:
        return None
    try:
        obj = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    return obj if isinstance(obj, expect) else None


def _read_limited(path: Path, max_bytes: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise UntrustedDataError(f"{path.name} larger than {max_bytes // 1048576} MiB")
    return raw


# ---------------------------------------------------------------------------
# nmap
# ---------------------------------------------------------------------------
MAX_SCRIPT = 20_000          # characters kept of one script output – a device decides what it answers
_XML_REF = re.compile(rb"&#(?:x([0-9A-Fa-f]{1,8})|([0-9]{1,10}));")


def _xml_clean(raw: bytes) -> bytes:
    """Bytes and character references that XML 1.0 forbids -> '?', so that one answer does not spoil the file."""
    def ref(m):
        n = int(m.group(1), 16) if m.group(1) else int(m.group(2))
        ok = n in (9, 10, 13) or 0x20 <= n <= 0xD7FF or 0xE000 <= n <= 0xFFFD or 0x10000 <= n <= 0x10FFFF
        return m.group(0) if ok else b"?"
    return _XML_REF.sub(ref, re.sub(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]", b"?", raw))


def _nmap_hosts(raw: bytes, name: str) -> list:
    """The complete <host> blocks of a file that cannot be read as a whole, one by one; broken ones are reported."""
    out, bad, n = [], 0, 0
    for part in raw.split(b"</host>")[:-1]:
        i = part.rfind(b"<host ")
        i = part.rfind(b"<host>") if i < 0 else i
        if i < 0:
            continue
        try:
            el = parse_xml_limited(part[i:] + b"</host>", max_elements=MAX_XML_ELEMENTS - n)
            n += sum(1 for _ in el.iter())
            out.append(el)
        except (ET.ParseError, UntrustedDataError):
            bad += 1
    if bad:
        PARSE_ERRORS.append(f"{name}: {bad} host(s) with unreadable output left out")
    return out


def parse_nmap_xml(path: Path) -> dict:
    """-> {ip: {hostname, status, ports: {"445/tcp": {...}}, hostscripts: {id: out}}}"""
    hosts: dict = {}
    if not path.exists() or path.stat().st_size == 0:
        return hosts
    try:
        raw = _xml_clean(_read_limited(path, MAX_XML))
        found = parse_xml_limited(raw).findall("host")
    except UntrustedDataError as ex:
        PARSE_ERRORS.append(f"{path.name}: {ex}")
        return hosts
    except ET.ParseError:
        # nmap stopped by the time budget: the XML ends mid-way – read up to the last complete host
        cut = raw.rfind(b"</host>")
        if cut < 0:
            return hosts
        try:
            found = parse_xml_limited(raw[:cut + 7] + b"</nmaprun>").findall("host")
        except UntrustedDataError as ex:
            PARSE_ERRORS.append(f"{path.name}: {ex}")
            return hosts
        except ET.ParseError:
            found = _nmap_hosts(raw, path.name)
    for h in found:
        st = h.find("status")
        addr = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") == "ipv4"), None)
        if not addr:
            continue
        mac = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") == "mac"), None)
        vendor = next((a.get("vendor") for a in h.findall("address") if a.get("addrtype") == "mac"), None)
        hn = h.find("hostnames/hostname")
        entry = hosts.setdefault(addr, {"hostname": hn.get("name") if hn is not None else "",
                                        "status": st.get("state") if st is not None else "",
                                        "mac": mac or "", "vendor": vendor or "",
                                        "ports": {}, "hostscripts": {}})
        for p in h.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") not in ("open", "open|filtered"):
                continue
            svc = p.find("service")
            key = f"{p.get('portid')}/{p.get('protocol')}"
            entry["ports"][key] = {
                "state": state.get("state"),
                "service": svc.get("name", "") if svc is not None else "",
                "product": " ".join(filter(None, [svc.get("product"), svc.get("version")])) if svc is not None else "",
                "tunnel": svc.get("tunnel", "") if svc is not None else "",
                "scripts": {s.get("id"): s.get("output", "")[:MAX_SCRIPT] for s in p.findall("script")},
            }
        for s in h.findall("hostscript/script"):
            entry["hostscripts"][s.get("id")] = s.get("output", "")[:MAX_SCRIPT]
    return hosts


def nmap_discovery(r: Runner, cfg: dict, targets: Path, excludes: Path) -> list[str]:
    out = r.raw / "nmap_discovery.xml"
    sc = cfg["scan"]
    # --disable-arp-ping: no ARP requests for host discovery, ICMP/TCP only
    r.run("nmap_discovery", ["nmap", "-sn", "-n", "--disable-arp-ping", "-PE", "-PP",
                             "-PS21,22,23,80,135,139,443,445,3389,8080", "-PA80,443",
                             f"-{sc.get('timing', 'T3')}", "--max-rate", str(sc.get("max_rate", 300)),
                             "-iL", str(targets), "--excludefile", str(excludes), "-oX", str(out)])
    return sorted([ip for ip, h in parse_nmap_xml(out).items() if h["status"] == "up"],
                  key=lambda x: ipaddress.ip_address(x))


def _ptr_query(ip: str, server: str, timeout: float = 1.0, tries: int = 2, port: int = 53) -> str | None:
    """One PTR query via UDP straight to server (no extra library). None = no answer, "" = no record.
    Multiple PTR records (DNS rotates their order) are sorted and joined with " / " so the result stays
    the same from run to run."""
    import secrets
    import struct
    qname = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    for _ in range(tries):
        qid = secrets.randbelow(0x10000)
        pkt = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
        pkt += b"".join(bytes([len(x)]) + x.encode() for x in qname.split(".")) + b"\x00" + struct.pack(">HH", 12, 1)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as so:
                so.settimeout(timeout)
                so.connect((server, port))          # only answers of this server count
                so.send(pkt)
                data = so.recv(1500)
        except OSError:
            continue
        if len(data) < 12 or struct.unpack(">H", data[:2])[0] != qid:
            continue
        flags, qd, an = struct.unpack(">HHH", data[2:8])
        if flags & 0x000F:              # NXDOMAIN or similar
            return ""

        def name_at(off: int, depth: int = 0) -> tuple[str, int]:
            labels, jumped, end = [], False, off
            while depth < 20:
                n = data[off]
                if n == 0:
                    off += 1
                    break
                if n & 0xC0 == 0xC0:
                    ptr = struct.unpack(">H", data[off:off + 2])[0] & 0x3FFF
                    if not jumped:
                        end = off + 2
                    jumped, off, depth = True, ptr, depth + 1
                    continue
                labels.append(data[off + 1:off + 1 + n].decode(errors="replace"))
                off += n + 1
            return ".".join(labels), (end if jumped else off)
        off, found = 12, []
        try:
            for _ in range(qd):
                _, off = name_at(off)
                off += 4
            for _ in range(an):
                _, off = name_at(off)
                typ, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
                off += 10
                if typ == 12:
                    n = name_at(off)[0].rstrip(".")
                    if n and n.lower() not in (x.lower() for x in found):
                        found.append(n)
                off += rdlen
        except (IndexError, struct.error):
            pass
        return " / ".join(sorted(found, key=str.lower))
    return None


def rdns_lookup(r: Runner, cfg: dict, targets: Path, excludes: Path, server: str) -> dict:
    """Reverse DNS for all addresses in scope, in parallel with a 1 s timeout, straight at the DNS server.
    No packets to the hosts themselves. -> {ip: hostname}"""
    from concurrent.futures import ThreadPoolExecutor
    ex_nets = [ipaddress.ip_network(x.strip(), strict=False) for x in excludes.read_text().split() if x.strip()]
    ips = []
    for t in targets.read_text().split():
        net = ipaddress.ip_network(t.strip(), strict=False)
        for a in (net.hosts() if net.num_addresses > 2 else [net.network_address]):
            if not any(a in n for n in ex_nets):
                ips.append(str(a))
    t0 = time.time()
    if r.ui:
        r.ui.cmd_start("rdns", f"PTR queries to {server} for {len(ips)} addresses (parallel, 1 s timeout)")
    res, noanswer = {}, 0
    with ThreadPoolExecutor(max_workers=64) as ex:
        for ip, name in zip(ips, ex.map(lambda i: _ptr_query(i, server), ips)):
            if name:
                res[ip] = name.rstrip(".")
            elif name is None:
                noanswer += 1
    write_private((r.raw / "rdns.txt"), "".join(f"{ip}\t{n}\n" for ip, n in res.items()))
    note = f"{noanswer} queries without an answer" if noanswer > len(ips) * 0.5 else ""
    if r.ui:
        r.ui.cmd_end("rdns", time.time() - t0, not note, note)
    r.log(f"   Reverse DNS: {len(res)} names for {len(ips)} addresses" + (f", {noanswer} without an answer from the server" if noanswer else ""))
    return res


def nmap_rdns(r: Runner, cfg: dict, targets: Path, excludes: Path) -> dict:
    """Reverse DNS over the whole scope, without packets to the hosts.
    Finds machines with a DNS record that do not answer to ping (e.g. Windows clients with a firewall).
    -> {ip: hostname}"""
    out = r.raw / "nmap_rdns.xml"
    # ask the DC directly: the system resolver (under WSL the Windows DNS proxy) is very slow for ~2000 PTR queries
    dns = cfg.get("scan", {}).get("dns_server") or (cfg.get("ad") or {}).get("dc_ip")
    if dns:
        res = rdns_lookup(r, cfg, targets, excludes, dns)
        if res:
            return res
        r.log("  ! own PTR query returned nothing – falling back to nmap -sL")
    r.run("nmap_rdns", ["nmap", "-sL", "-R", *(["--dns-servers", dns] if dns else []),
                        "-iL", str(targets), "--excludefile", str(excludes), "-oX", str(out)])
    return {ip: h["hostname"] for ip, h in parse_nmap_xml_all(out).items() if h.get("hostname")}


def parse_nmap_xml_all(path: Path) -> dict:
    """Like parse_nmap_xml, but including hosts without status "up" (for -sL)."""
    hosts: dict = {}
    if not path.exists() or path.stat().st_size == 0:
        return hosts
    try:
        root = parse_xml_limited(_read_limited(path, MAX_XML))
    except (ET.ParseError, UntrustedDataError, OSError) as ex:
        PARSE_ERRORS.append(f"{path.name}: {ex}")
        return hosts
    for h in root.findall("host"):
        addr = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") == "ipv4"), None)
        hn = h.find("hostnames/hostname")
        if addr:
            hosts[addr] = {"hostname": hn.get("name") if hn is not None else ""}
    return hosts


BUDGET_DEFAULT = {"tcp": 120, "udp": 45}   # minutes


def budget_seconds(cfg: dict, step: str) -> int:
    """Time budget of a scan step. nmap is stopped after it; finished hosts count, the rest is listed in the report
    as "not scanned". That way an unattended run never hangs in one step for hours."""
    b = ((cfg.get("scan") or {}).get("budget_minutes") or {})
    return int(b.get(step, BUDGET_DEFAULT.get(step, 120))) * 60


def nmap_done_hosts(path: Path) -> set:
    """IPs nmap has finished scanning (also without open ports) – also from an aborted XML."""
    if not path.exists():
        return set()
    try:
        txt = _read_limited(path, MAX_XML).decode("utf-8", "replace")
    except (UntrustedDataError, OSError):
        return set()
    txt = txt[:txt.rfind("</host>") + 7]
    done = set()
    for m in re.finditer(r'<host\b([^>]*)>.*?<address addr="([\d.]+)" addrtype="ipv4"', txt, re.S):
        if 'timedout="true"' not in m.group(1):   # aborted by --host-timeout = not finished
            done.add(m.group(2))
    return done


QUICK_PORTS = [22, 80, 135, 139, 443, 445, 3389, 5985, 8080, 9100]


def nmap_quickprobe(r: Runner, cfg: dict, ips: list[str]) -> list[str]:
    """Quick check for hosts known only from DNS: does any typical port answer at all? (one retry,
    max. 30 s per host). Only hosts that answer go into the full TCP scan."""
    sc = cfg["scan"]
    lst = r.raw / "dns_only.txt"
    write_private(lst, "\n".join(ips) + "\n")
    out = r.raw / "nmap_dnsprobe.xml"
    ports = sc.get("dns_probe_ports") or QUICK_PORTS
    r.run("nmap_dnsprobe", ["nmap", "-sS", "-n", "-Pn", f"-{sc.get('timing', 'T3')}", "--max-rate",
                            str(sc.get("max_rate", 300)), "--max-retries", "1", "--host-timeout", "30s",
                            "-p", ",".join(map(str, ports)), "--open", "-iL", str(lst), "-oX", str(out)])
    return sorted(ip for ip, h in parse_nmap_xml(out).items() if h.get("ports"))


NMAP_TCP_SCRIPTS = ",".join([
    "smb2-security-mode", "smb-protocols", "rdp-enum-encryption", "ftp-anon",
    "ssh2-enum-algos", "ssh-auth-methods", "sshv1", "http-title", "http-ntlm-info",
    "ms-sql-ntlm-info", "ssl-cert",     # ssl-cert: device name from the certificate (one handshake per TLS port)
])
# scripts that only serve certain checks – left out when none of them runs (selection.py); the others name the device
SCRIPT_CHECKS = {"smb2-security-mode": ("001",), "smb-protocols": ("002",), "rdp-enum-encryption": ("003",),
                 "ftp-anon": ("019",), "ssh2-enum-algos": ("035",), "sshv1": ("035",), "ssh-auth-methods": ("048",),
                 "dns-recursion": ("040",), "nbstat": ("004",), "ms-sql-info": ("017", "021", "047"), "rpcinfo": ("033",)}
UDP_PORT_CHECKS = {53: ("040",), 111: ("033",), 137: ("004",), 161: ("023",), 1434: ("017", "021", "047")}


def _scripts(cfg: dict, names: str) -> str:
    return ",".join(s for s in names.split(",") if s not in SCRIPT_CHECKS or S.want(cfg, *SCRIPT_CHECKS[s]))


def nmap_tcp(r: Runner, cfg: dict, live: Path, light: bool = False) -> dict:
    sc = cfg["scan"]
    if light:
        ports = sorted(set(top_tcp_ports(100)) | set(sc.get("tcp_extra_ports", [])))
    else:
        ports = sorted(set(top_tcp_ports(int(sc.get("tcp_top_ports", 1000)))) | set(sc.get("tcp_extra_ports", [])))
    if not ports:
        ports = sorted(set(sc.get("tcp_extra_ports", [22, 80, 443, 445])))
    # ports answered by a device in between (firewall with SIP/SCCP helper): cost timeouts per host with -sV
    excl = {int(p) for p in sc.get("tcp_exclude_ports", [2000, 5060]) or []}
    ports = [p for p in ports if p not in excl]
    out = r.raw / "nmap_tcp.xml"
    cmd = ["nmap", "-sS", "-n", "-Pn", f"-{sc.get('timing', 'T3')}", "--max-rate", str(sc.get("max_rate", 300)),
           "--stats-every", "30s",
           # single hosts that do not answer or rate-limit RST/ICMP would otherwise slow down the whole batch:
           # fewer retries, upper limit per host; ignore RST rate limiting (we only care about open ports)
           "--max-retries", str(sc.get("tcp_max_retries", 2)), "--defeat-rst-ratelimit",
           "--host-timeout", f"{int(sc.get('host_timeout_minutes', 20))}m",
           "-p", ",".join(map(str, ports)), "-iL", str(live), "-oX", str(out)]
    if not light:
        # ssh-auth-methods would otherwise ask as "root" – an own name makes the trace in auth.log unambiguous
        cmd[1:1] = ["-sV", "--version-light", "--script", _scripts(cfg, NMAP_TCP_SCRIPTS),
                    "--script-args", "ssh.user=n8watch-probe"]
    r.run("nmap_tcp", cmd, timeout=budget_seconds(cfg, "tcp"))
    return parse_nmap_xml(out)


def nmap_smb(r: Runner, cfg: dict, ips: list[str]) -> dict:
    """SMB signing and dialects for the hosts whose NetExec banner left them open and that have no answer from the port scan.
    Only negotiates, no logon. -> {ip: {script: output}}"""
    lst, out = r.raw / "smb_unclear.txt", r.raw / "nmap_smb.xml"
    write_private(lst, "\n".join(ips) + "\n")
    sc = cfg["scan"]
    r.run("nmap_smb", ["nmap", "-sS", "-n", "-Pn", f"-{sc.get('timing', 'T3')}", "--max-rate", str(sc.get("max_rate", 300)),
                       "--host-timeout", "2m", "-p", "445", "--script", _scripts(cfg, "smb2-security-mode,smb-protocols"),
                       "-iL", str(lst), "-oX", str(out)], timeout=1800)
    return {ip: h["hostscripts"] for ip, h in parse_nmap_xml(out).items() if ip in set(ips) and h["hostscripts"]}


def web_versions(r: Runner, hosts: dict) -> dict:
    """Versions of Exchange, vCenter and ASP.NET without a logon (webversions.py), after the port scan."""
    import webversions as W
    t0 = time.time()
    if r.ui:
        r.ui.cmd_start("web_versions", "HTTP(S) requests for the versions of Exchange, vCenter and ASP.NET (no logon)")
    res, lines = W.collect(hosts)
    write_private(r.raw / "web_versions.txt", "\n".join(lines) + "\n")
    if r.ui:
        r.ui.cmd_end("web_versions", time.time() - t0)
    return res


def nmap_udp(r: Runner, cfg: dict, live: Path) -> dict:
    sc = cfg["scan"]
    out = r.raw / "nmap_udp.xml"
    ports = [p for p in sc.get("udp_ports", [53, 111, 123, 137, 161, 623, 1434, 1900])
             if int(p) not in UDP_PORT_CHECKS or S.want(cfg, *UDP_PORT_CHECKS[int(p)])]
    if not ports:
        return {}
    scripts = _scripts(cfg, "dns-recursion,nbstat,ms-sql-info,rpcinfo")
    r.run("nmap_udp", ["nmap", "-sU", "-n", "-Pn", f"-{sc.get('timing', 'T3')}", "--stats-every", "30s",
                       "--max-rate", str(sc.get("max_rate", 300)),
                       "-p", ",".join(map(str, ports)), *(["--script", scripts] if scripts else []),
                       "-iL", str(live), "-oX", str(out), "--open"], timeout=budget_seconds(cfg, "udp"))
    return parse_nmap_xml(out)


# ---------------------------------------------------------------------------
# NetExec (nxc)
# ---------------------------------------------------------------------------
def _flag(line: str, key: str) -> str | None:
    m = re.search(rf"\({re.escape(key)}:([^)]*)\)", line, re.I)
    return m.group(1).strip() if m else None


def parse_nxc_banner(text: str, proto: str) -> dict:
    """SMB/LDAP banner lines: '<PROTO> <ip> <port> <name> [*] <os> (name:..)(domain:..)(signing:..)...'"""
    res = {}
    for line in text.splitlines():
        m = re.match(rf"^{proto}\s+{IP_RE}\s+\d+\s+(\S+)\s+\[\*\]\s+(.*)$", line.strip(), re.I)
        if not m:
            continue
        ip, name, rest = m.groups()
        os_str = "" if rest.lstrip().startswith("(") else re.split(r"\s\(", rest, maxsplit=1)[0].strip()
        res[ip] = {"name": _flag(rest, "name") or name, "domain": _flag(rest, "domain") or "",
                   "os": os_str, "signing": _flag(rest, "signing"), "smbv1": _flag(rest, "SMBv1"),
                   "channel_binding": _flag(rest, "channel binding"),
                   "null_auth": _flag(rest, "Null Auth"), "raw": line.strip()}
    return res


def parse_nxc_shares(text: str) -> dict:
    """Shares listed without logon -> {ip: ["share (READ)", "share (visible only)", …]}.
    The list of share names alone is anonymous enumeration (NWATCH-018), even without read/write access."""
    res: dict = {}
    in_list: dict = {}
    for line in text.splitlines():
        m = re.match(rf"^SMB\s+{IP_RE}\s+\d+\s+\S+\s+(.*)$", line.strip())
        if not m:
            continue
        ip, rest = m.groups()
        if rest.startswith("[*] Enumerated shares"):
            in_list[ip] = True
            continue
        if rest.startswith("[") or not in_list.get(ip):
            if rest.startswith("[-]") or rest.startswith("[+]"):
                in_list[ip] = False if rest.startswith("[-]") else in_list.get(ip, False)
            continue
        cols = rest.split()
        if not cols or cols[0] in ("Share", "-----") or set(cols[0]) <= {"-"}:
            continue
        share = cols[0]
        if share.upper() == "IPC$":
            continue
        pm = re.match(r"^\S+\s+(READ(?:,WRITE)?|WRITE)\b", rest)
        res.setdefault(ip, []).append(f"{share} ({pm.group(1) if pm else 'visible only'})")
    return res


def _is_ip(x: str) -> bool:
    try:
        ipaddress.ip_address(x)
        return True
    except ValueError:
        return False


def parse_nxc_success(text: str, proto: str) -> list[str]:
    """IPs with a '[+]' line (successful authentication)."""
    ips = []
    for line in text.splitlines():
        m = re.match(rf"^{proto}\s+{IP_RE}\s+\d+\s+\S+\s+\[\+\]", line.strip(), re.I)
        if m and "(Guest)" not in line and _is_ip(m.group(1)):
            ips.append(m.group(1))
    return sorted(set(ips), key=lambda x: ipaddress.ip_address(x))


def parse_nxc_users(text: str) -> dict:
    """Hosts that returned a user list -> {ip: count}"""
    res: dict = {}
    for line in text.splitlines():
        m = re.match(rf"^SMB\s+{IP_RE}\s+\d+\s+\S+\s+\[\+\]\s+Enumerated\s+(\d+)", line.strip(), re.I)
        if m:
            res[m.group(1)] = int(m.group(2))
        m2 = re.match(rf"^SMB\s+{IP_RE}\s+\d+\s+\S+\s+-Username-", line.strip())
        if m2:
            res.setdefault(m2.group(1), -1)
    return res


def parse_nxc_reg_sessions(text: str) -> dict:
    """nxc smb --reg-sessions -> {ip: [DOMAIN\\user, …]} (domain accounts only, no NT SERVICE)."""
    res: dict = {}
    for line in text.splitlines():
        m = re.match(rf"^SMB\s+{IP_RE}\s+\d+\s+\S+\s+(.*)$", line.strip())
        if not m:
            continue
        ip, rest = m.groups()
        if "Remote Registry enumerated sessions" in rest:
            res.setdefault(ip, [])
            continue
        mu = re.match(r"^(\S+\\\S+)\s+S-1-5-21-", rest)
        if mu and ip in res:
            res[ip].append(mu.group(1))
    return res


def parse_nxc_sessions(text: str) -> dict:
    res: dict = {}
    current = None
    for line in text.splitlines():
        s = line.strip()
        m = re.match(rf"^SMB\s+{IP_RE}\s+\d+\s+\S+\s+(.*)$", s)
        if not m:
            continue
        ip, rest = m.groups()
        if re.search(r"Enumerated sessions", rest, re.I):
            current = ip
            res.setdefault(ip, [])
            continue
        if current == ip and re.match(r"^\\\\\S+", rest):
            res[ip].append(rest.split()[0])
    return {k: v for k, v in res.items() if v}


# NTSTATUS answers that mean "these credentials must not be used again in this run"
CRED_REJECTED = ("STATUS_LOGON_FAILURE", "STATUS_ACCOUNT_LOCKED_OUT", "STATUS_ACCOUNT_DISABLED", "STATUS_ACCOUNT_EXPIRED",
                 "STATUS_PASSWORD_EXPIRED", "STATUS_PASSWORD_MUST_CHANGE", "STATUS_ACCOUNT_RESTRICTION",
                 "STATUS_INVALID_LOGON_HOURS", "STATUS_INVALID_WORKSTATION", "STATUS_NO_SUCH_USER", "STATUS_WRONG_PASSWORD")


def creds_gate(r: Runner, cfg: dict, creds: dict) -> dict:
    """Exactly one SMB logon at ad.dc_ip before any other logon of the run.
    -> {"ok": True} or {"ok": False, "reason": …}. Not ok means: no further logon in this run, so a wrong or changed
    password (or a locked account) never turns into dozens of failed logons on servers and SQL instances."""
    user, pw = creds.get("AUDIT_USER", ""), creds.get("AUDIT_PASS", "")
    dc, dom = cfg["ad"].get("dc_ip"), cfg["ad"].get("domain", "")
    if not (user and pw):
        return {"ok": False, "reason": "no audit credentials"}
    nxc = nxc_bin()
    if not (nxc and dc):
        return {"ok": False, "reason": "logon not verifiable (NetExec or ad.dc_ip missing) – no logons in this run"}
    sc = cfg.get("scope") or {}
    if not in_scope(str(dc), sc.get("include") or [], sc.get("exclude") or []):        # AUD-007, also when called alone
        return {"ok": False, "reason": f"DC {dc} outside the scan scope or excluded – no logons in this run"}
    out = r.run("creds_check_dc", [nxc, "smb", str(dc), "-u", user, "-p", pw, "-d", dom], redact=[pw])
    if parse_nxc_success(out, "SMB"):
        return {"ok": True}
    st = next((x for x in CRED_REJECTED if x in (out or "")), None)
    if st:
        return {"ok": False, "status": st, "reason": f"audit account rejected at the DC ({st}) – no further logons in this run"
                                                       " (check the password in the credentials file / the account in AD)"}
    return {"ok": False, "reason": "no clear answer from the DC to the logon check (unreachable or timeout) – "
                                   "no logons in this run"}


def nxc_collect(r: Runner, cfg: dict, smb_hosts: Path, dc_hosts: Path, ssh_hosts: Path,
                creds: dict) -> dict:
    nxc = nxc_bin()
    data = {"available": bool(nxc)}
    if not nxc:
        return data
    user, pw = creds.get("AUDIT_USER", ""), creds.get("AUDIT_PASS", "")
    dom = cfg["ad"].get("domain", "")
    hosts = smb_hosts.read_text().split()
    sc = cfg.get("scan", {})
    each = {"per_host": int(sc.get("nxc_per_host_seconds", 120)), "workers": int(sc.get("nxc_workers", 16))}
    if smb_hosts.stat().st_size:
        txt = r.run("nxc_smb_banner", [nxc, "smb", str(smb_hosts)])
        data["smb"] = parse_nxc_banner(txt, "SMB")
        # --shares would otherwise test write access by creating/deleting a directory -> only with --no-write-check
        if not S.want(cfg, "018"):
            pass
        elif nxc_supports(nxc, "smb", "--no-write-check"):
            null = r.run_each("nxc_smb_null_shares", [nxc, "smb", "{host}", "-u", "", "-p", "", "--shares",
                                                      "--no-write-check"], hosts, **each)
            guest = r.run_each("nxc_smb_guest_shares", [nxc, "smb", "{host}", "-u", "guest", "-p", "", "--shares",
                                                        "--no-write-check"], hosts, **each)
            data["anon_shares"] = {**parse_nxc_shares(guest), **parse_nxc_shares(null)}
        else:
            data["shares_skipped"] = "NetExec does not know --no-write-check – share check skipped (it would write)"
            r.log("  ! " + data["shares_skipped"])
    if smb_hosts.stat().st_size and S.want(cfg, "018"):
        # anonymous user list on all SMB hosts (e.g. Samba), not only on DCs
        nu = r.run_each("nxc_smb_null_users", [nxc, "smb", "{host}", "-u", "", "-p", "", "--users"], hosts, **each)
        data["anon_users"] = parse_nxc_users(nu)
    if dc_hosts.stat().st_size and S.want(cfg, "041", "042"):
        lb = r.run("nxc_ldap_banner", [nxc, "ldap", str(dc_hosts)])
        data["ldap"] = parse_nxc_banner(lb, "LDAP")
    if user and pw and S.want(cfg, "008", "009", "043", "044"):
        banner = data.get("smb") or {}
        auth_hosts = [h for h in hosts if auth_allowed(h, cfg, banner)]
        skipped = sorted(set(hosts) - set(auth_hosts), key=lambda x: tuple(int(p) for p in x.split(".")) if x.count(".") == 3 else (999,))
        if skipped and S.want(cfg, "009", "043"):
            data["auth_skipped"] = skipped
            r.log(f"  · no logon with the audit account to {len(skipped)} host(s) not in the allowlist ad.auth_scope"
                  f"{'' if cfg['ad'].get('auth_scope') else ' (not set – only the DC gets a logon)'}"
                  f" or not reporting the domain: {', '.join(skipped[:8])}{' …' if len(skipped) > 8 else ''}")
        smb_hosts = r.raw / "smb_auth_hosts.txt"
        write_private(smb_hosts, "\n".join(auth_hosts) + ("\n" if auth_hosts else ""))
        hosts = auth_hosts
        dc = cfg["ad"].get("dc_ip")
        if dc and S.want(cfg, "008"):
            a = r.run("nxc_smb_auth_dc", [nxc, "smb", dc, "-u", user, "-p", pw, "-d", dom], redact=[pw])
            data["ntlm_auth_ok"] = bool(parse_nxc_success(a, "SMB"))
            data["ntlm_auth_raw"] = a[-500:]
        queried = []            # AUD-001: per session query, the hosts that really answered it (logon worked)
        if dc and cfg.get("checks", {}).get("ntlm_reflection") and smb_hosts.stat().st_size:
            refl = r.run("nxc_smb_ntlm_reflection", [nxc, "smb", str(smb_hosts), "-u", user, "-p", pw, "-d", dom,
                                                     "-M", "ntlm_reflection"], redact=[pw])
            # only NetExec's own lines tell that the module is missing – lines of a host carry names it chose itself
            own = "\n".join(x for x in refl.splitlines() if not re.match(rf"\S+\s+{IP_RE}\s", x.strip())).lower()
            if "not found" in own or "invalid module" in own:
                data["ntlm_reflection"] = None
            else:
                data["ntlm_reflection"] = sorted({m.group(1) for m in re.finditer(
                    rf"^NTLM_REF\S*\s+{IP_RE}.*VULNERABLE", refl, re.M | re.I)})
        if smb_hosts.stat().st_size and S.want(cfg, "009"):
            if nxc_supports(nxc, "smb", "--sessions"):
                s = r.run_each("nxc_smb_sessions", [nxc, "smb", "{host}", "-u", user, "-p", pw, "-d", dom,
                                                    "--sessions"], hosts, redact=[pw], **each)
                data["sessions"] = parse_nxc_sessions(s)
                queried.append(set(parse_nxc_success(s, "SMB")) | set(data["sessions"]))
            else:
                answered: set = set()
                ss = netsessionenum(r, smb_hosts.read_text().split(), user, pw, dom, answered)
                if ss is not None:
                    data["sessions"] = ss
                    queried.append(answered)
            # logged-on users via the remote registry (HKEY_USERS) – read only
            if nxc_supports(nxc, "smb", "--reg-sessions"):
                rs = r.run_each("nxc_smb_reg_sessions", [nxc, "smb", "{host}", "-u", user, "-p", pw, "-d", dom,
                                                         "--reg-sessions"], hosts, redact=[pw], **each)
                data["reg_sessions"] = parse_nxc_reg_sessions(rs)
                queried.append(set(parse_nxc_success(rs, "SMB")) | set(data["reg_sessions"]))
        if queried:
            data["sessions_checked"] = sorted(set.intersection(*queried))
        if cfg.get("checks", {}).get("ssh_domain_creds") and S.want(cfg, "044") and ssh_hosts.stat().st_size:
            # SSH sends the password itself to the server: only to hosts in an explicit ad.auth_scope
            if not cfg["ad"].get("auth_scope"):
                data["ssh_domain_skipped"] = "ad.auth_scope not set – the password is not sent to SSH servers"
                r.log("  ! " + data["ssh_domain_skipped"])
            else:
                sh = [h for h in ssh_hosts.read_text().split() if auth_allowed(h, cfg, member=False)]
                if sh:
                    lst = r.raw / "ssh_auth_hosts.txt"
                    write_private(lst, "\n".join(sh) + "\n")
                    s = r.run("nxc_ssh_domain", [nxc, "ssh", str(lst), "-u", user, "-p", pw], redact=[pw])
                    data["ssh_domain_ok"] = parse_nxc_success(s, "SSH")
    data["timeouts"] = dict(getattr(r, "timeouts", {}))
    return data


SESSION_SECONDS = 60         # for one host, however slowly it answers


def _each_limited(fn, items: list, workers: int, seconds: float, late) -> list:
    """fn(item) in parallel with a total time limit per item (a socket timeout only covers a single read). What takes
    longer is given up – its thread is a daemon and holds up nothing – and late(item) is the result."""
    out: dict = {}
    running: dict = {}
    todo = list(enumerate(items))[::-1]

    def work(i, x, box):
        box.append(fn(x))
    while todo or running:
        while todo and len(running) < max(1, workers):
            i, x = todo.pop()
            box: list = []
            th = threading.Thread(target=work, args=(i, x, box), daemon=True)
            th.start()
            running[i] = (th, x, box, time.monotonic() + seconds)
        next(iter(running.values()))[0].join(0.05)
        for i, (th, x, box, end) in list(running.items()):
            if not th.is_alive() or time.monotonic() >= end:
                out[i] = box[0] if box else late(x)
                del running[i]
    return [out[i] for i in sorted(out)]


def netsessionenum(r: Runner, hosts: list[str], user: str, pw: str, dom: str, answered: set | None = None) -> dict | None:
    """NetrSessionEnum (level 10) via \\pipe\\srvsvc with the audit account – read only.
    Result: {ip: ["\\\\client user", …]} for hosts that hand out sessions to regular domain users.
    answered (if given) collects the hosts with a clear answer: sessions listed, or the query refused (access denied)."""
    try:
        from impacket.dcerpc.v5 import srvs, transport
    except ImportError:
        r.log("  ! python3-impacket missing – sessions (NWATCH-009) cannot be checked")
        return None
    t0 = time.time()
    if r.ui:
        r.ui.cmd_start("netsessionenum", f"NetrSessionEnum (srvsvc) as {dom}\\{user} against {len(hosts)} SMB hosts")
    def one(ip: str):
        # in impacket set_connect_timeout applies to the whole SMB connection (socket timeout), not just the connect
        try:
            rpct = transport.DCERPCTransportFactory(f"ncacn_np:{ip}[\\pipe\\srvsvc]")
            rpct.set_credentials(user, pw, dom)
            rpct.set_connect_timeout(8)
            dce = rpct.get_dce_rpc()
            dce.connect()
            dce.bind(srvs.MSRPC_UUID_SRVS)
            resp = srvs.hNetrSessionEnum(dce, NULL, NULL, 10)
            ent = [f"{x['sesi10_cname'][:-1]} {x['sesi10_username'][:-1]}"
                   for x in resp["InfoStruct"]["SessionInfo"]["Level10"]["Buffer"]]
            dce.disconnect()
            # our own query session does not count; query allowed = finding, even without other sessions
            return ip, f"{ip} OK {len(ent)} sessions: {', '.join(ent)}", \
                [e for e in ent if e.split()[-1].lower() != user.lower()]
        except Exception as e:  # noqa: BLE001
            return ip, f"{ip} {type(e).__name__}: {str(e)[:160]}", None

    res, lines = {}, []
    for ip, line, ent in _each_limited(one, hosts, 16, SESSION_SECONDS,
                                       lambda h: (h, f"{h} no complete answer within {SESSION_SECONDS} s", None)):
        lines.append(line)
        if ent is not None:
            res[ip] = ent
        if answered is not None and (ent is not None or re.search(r"access_denied", line, re.I)):
            answered.add(ip)
    write_private((r.raw / "netsessionenum.txt"), "\n".join(lines) + "\n")
    if r.ui:
        r.ui.cmd_end("netsessionenum", time.time() - t0)
    return res


NULL = "\x00"


# ---------------------------------------------------------------------------
# SNMP
# ---------------------------------------------------------------------------
def snmp_communities(r: Runner, cfg: dict, snmp_hosts: Path) -> dict | None:
    if not tool_path("onesixtyone") or not snmp_hosts.stat().st_size:
        return None
    cf = r.raw / "communities.txt"
    write_private(cf, "\n".join(cfg["scan"].get("snmp_communities", ["public", "private"])) + "\n")
    out = r.run("onesixtyone", ["onesixtyone", "-c", str(cf), "-i", str(snmp_hosts)])
    res: dict = {}
    for m in re.finditer(rf"^{IP_RE}\s+\[([^\]]+)\]\s+(.*)$", out, re.M):
        res.setdefault(m.group(1), []).append(m.group(2))
    return res


# ---------------------------------------------------------------------------
# Environment
# ---------------------------------------------------------------------------
def wsl_nat_mode(iface: str) -> str | None:
    """Detects Kali under WSL2 in NAT mode: scans then go through the NAT of the Windows host."""
    try:
        if "microsoft" not in open("/proc/version", encoding="utf-8").read().lower():
            return None
        out = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", iface],
                             capture_output=True, text=True, env=tool_env()).stdout
    except OSError:
        return None
    for m in re.finditer(r"inet (\d+\.\d+\.\d+\.\d+)/", out):
        if ipaddress.ip_address(m.group(1)) in ipaddress.ip_network("172.16.0.0/12"):
            return f"WSL2 in NAT mode ({iface} {m.group(1)})"
    return None


# ---------------------------------------------------------------------------
# LDAP (read-only, with the audit account)
# ---------------------------------------------------------------------------
def parse_nxc_query(text: str) -> list[dict]:
    """Output of `nxc ldap … --query FILTER ATTRS` -> [{dn, attrs: {name: [values]}}].
    Format NetExec 1.5.1 (verified on Kali):
      LDAP <ip> 389 <dc> [+] Response for object: CN=krbtgt,CN=Users,…
      LDAP <ip> 389 <dc> pwdLastSet           0
      LDAP <ip> 389 <dc> sAMAccountName       krbtgt
    Multiple values are space-separated on one line (possibly with the prefix "SetOf:")."""
    objs: list[dict] = []
    for line in text.splitlines():
        m = re.match(rf"^LDAP\s+{IP_RE}\s+\d+\s+\S+\s+(.*)$", line.strip())
        if not m:
            continue
        rest = m.group(2).strip()
        mo = re.search(r"Response for object:\s*(.+)$", rest)
        if mo:
            objs.append({"dn": mo.group(1).strip(), "attrs": {}, "raw": {}})
            continue
        # NetExec 1.5: "pwdLastSet           0" (without colon); older versions possibly with ":"
        ma = re.match(r"^([A-Za-z][\w-]*):?\s+(.*)$", rest)
        if ma and objs:
            vals = ma.group(2).replace("SetOf:", "").strip()
            objs[-1]["attrs"].setdefault(ma.group(1), []).extend(v for v in vals.split() if v)
            # single values with spaces (e.g. operatingSystem "Windows 10 Pro") also kept unsplit
            objs[-1]["raw"][ma.group(1)] = vals
    return objs


def _filetime(v: str) -> str | None:
    """pwdLastSet: Windows FILETIME (100 ns since 1601) or already a date -> ISO string (UTC)."""
    v = (v or "").strip()
    if v.isdigit():
        n = int(v)
        if n == 0:
            return None
        return datetime.fromtimestamp((n - 116444736000000000) / 1e7, tz=timezone.utc).isoformat()
    try:
        d = datetime.fromisoformat(v.replace(" ", "T"))
        return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).isoformat()
    except ValueError:
        return None


def _gentime(v: str) -> str | None:
    """whenCreated: 20260131093000.0Z -> ISO string (UTC)."""
    m = re.match(r"(\d{14})(?:\.\d+)?Z$", str(v or ""))
    return datetime.strptime(m.group(1), "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc).isoformat() if m else None


# the LDAP queries of both clients (NetExec and ldap3) – one definition, one evaluation (ldap_shape)
LDAP_QUERIES = {
    "domain": ("(objectClass=domain)", ["ms-DS-MachineAccountQuota", "gPLink", "gPOptions", "minPwdLength", "lockoutThreshold",
                                        "pwdProperties", "pwdHistoryLength"]),
    "krbtgt": ("(sAMAccountName=krbtgt)", ["pwdLastSet"]),
    "spn": ("(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*)"
            "(!(userAccountControl:1.2.840.113556.1.4.803:=2))(!(sAMAccountName=krbtgt)))",
            ["sAMAccountName", "servicePrincipalName"]),
    # enabled accounts without Kerberos pre-authentication (no ticket is requested)
    "asrep": ("(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304)"
              "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))", ["sAMAccountName"]),
    # enabled accounts (users and computers, no trusts) with "password not required", reversible encryption or DES only
    "weakflags": ("(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.804:=2097312)"
                  "(!(userAccountControl:1.2.840.113556.1.4.803:=2))(!(userAccountControl:1.2.840.113556.1.4.803:=2048)))",
                  ["sAMAccountName", "userAccountControl"]),
    # text fields every domain user can read; the texts are searched in memory and never stored
    "texts": ("(&(objectClass=user)(|(description=*)(info=*)(comment=*))(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
              ["sAMAccountName", "description", "info", "comment"]),
    # LAPS: only the expiry dates, never the attributes with the password. userCertificate: device certificate of a hybrid join
    "laps": ("(&(objectCategory=computer)(operatingSystem=Windows*)(!(userAccountControl:1.2.840.113556.1.4.803:=2))"
             "(!(userAccountControl:1.2.840.113556.1.4.803:=8192)))",
             ["dNSHostName", "operatingSystem", "lastLogonTimestamp", "ms-Mcs-AdmPwdExpirationTime",
              "msLAPS-PasswordExpirationTime", "userCertificate", "servicePrincipalName"]),
    "unconstrained": ("(&(userAccountControl:1.2.840.113556.1.4.803:=524288)"
                      "(!(userAccountControl:1.2.840.113556.1.4.803:=8192)))", ["sAMAccountName"]),
    "mssql": ("(servicePrincipalName=MSSQLSvc/*)", ["servicePrincipalName"]),
    # OS of all enabled computer accounts in AD
    "computers": ("(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
                  ["dNSHostName", "operatingSystem", "operatingSystemVersion", "lastLogonTimestamp"]),
    # Tier 0 vs. Protected Users: every group with its RID (primaryGroupToken) and parent groups; every account that
    # AdminSDHolder marks (adminCount=1 – members of protected groups, also nested) with its groups
    "groups": ("(objectCategory=group)", ["primaryGroupToken", "memberOf"]),
    "admins": ("(&(objectCategory=person)(objectClass=user)(adminCount=1))",
               ["sAMAccountName", "userAccountControl", "memberOf", "primaryGroupID", "pwdLastSet", "lastLogonTimestamp", "whenCreated"]),
    # NTLMv1: domain controllers, the OUs with linked GPOs and the GPOs (name, disabled parts)
    "dcs": ("(userAccountControl:1.2.840.113556.1.4.803:=8192)", ["dNSHostName", "operatingSystem"]),
    "gpo_ous": ("(&(objectClass=organizationalUnit)(gPLink=*))", ["gPLink", "gPOptions"]),
    "gpos": ("(objectClass=groupPolicyContainer)", ["displayName", "flags", "cn"]),
}
# query -> checks it serves; a query nobody needs is not sent
QUERY_CHECKS = {"domain": ("012", "051", "062", "063"), "krbtgt": ("011",), "spn": ("013",), "unconstrained": ("014",),
                "mssql": ("021", "047"), "computers": ("038",), "groups": ("050", "061"), "admins": ("050", "061"),
                "dcs": ("051",), "gpo_ous": ("051",), "gpos": ("051", "055", "056"), "asrep": ("057",),
                "weakflags": ("058",), "texts": ("059",), "laps": ("060",)}
# NetExec writes every answer into raw/ (the texts may hold passwords) and splits values at blanks: only with ldap3
LDAP3_ONLY = ("texts", "laps")
# queries that serve one check only -> its part of the result: refused by the DC, only this check has no result
OWN_RESULT = {"asrep": "asrep", "weakflags": "weak_flags", "texts": "text_passwords", "laps": "laps"}


class QueryRefused(RuntimeError):
    """The DC answered an LDAP query with an error: an empty or cut list is no all-clear."""


WEAK_FLAGS = {32: "password not required", 128: "password stored with reversible encryption", 2097152: "Kerberos with DES only"}
TIER0_RIDS = {512: "Domain Admins", 518: "Schema Admins", 519: "Enterprise Admins", 544: "Administrators"}
PROTECTED_USERS_RID = 525


def _dn_norm(dn: str) -> str:
    return ",".join(x.strip() for x in str(dn).split(",")).lower()


def tier0_shape(res: dict) -> dict:
    """Enabled accounts that are (also nested) members of Domain/Enterprise/Schema Admins or Administrators, and
    whether each one is (also nested) in Protected Users. Only from LDAP – nothing is changed or requested."""
    rid_of, parents = {}, {}
    for g in res.get("groups", []):
        dn = _dn_norm(g["dn"])
        tok = (g["attrs"].get("primaryGroupToken") or [""])[0]
        if str(tok).isdigit():
            rid_of[dn] = int(tok)
        parents[dn] = {_dn_norm(x) for x in g["attrs"].get("memberOf") or []}
    by_rid = {v: k for k, v in rid_of.items()}
    if not rid_of:
        return {"error": "groups without primaryGroupToken – RIDs not readable"}
    pu = by_rid.get(PROTECTED_USERS_RID)

    def closure(start: set) -> set:
        seen, todo = set(), list(start)
        while todo:
            g = todo.pop()
            if g in seen:
                continue
            seen.add(g)
            todo.extend(parents.get(g, ()))
        return seen

    out = []
    for u in res.get("admins", []):
        a = u["attrs"]
        uac = (a.get("userAccountControl") or ["0"])[0]
        if str(uac).isdigit() and int(uac) & 2:
            continue                                            # disabled
        groups = {_dn_norm(x) for x in a.get("memberOf") or []}
        pg = (a.get("primaryGroupID") or [""])[0]
        if str(pg).isdigit() and int(pg) in by_rid:
            groups.add(by_rid[int(pg)])
        allg = closure(groups)
        tier0 = sorted({TIER0_RIDS[rid_of[g]] for g in allg if rid_of.get(g) in TIER0_RIDS})
        if not tier0:
            continue                                            # adminCount left over from an earlier membership
        out.append({"user": (a.get("sAMAccountName") or [u["dn"]])[0], "groups": tier0,
                    "protected": bool(pu and pu in allg), "pwdlastset": _filetime((a.get("pwdLastSet") or [""])[0]),
                    "lastlogon": _filetime((a.get("lastLogonTimestamp") or [""])[0]),
                    "created": _gentime((a.get("whenCreated") or [""])[0])})
    return {"accounts": sorted(out, key=lambda x: x["user"].lower()), "protected_users_found": bool(pu)}


_GPLINK = re.compile(r"\[LDAP://cn=(\{[0-9a-f-]{36}\}),[^;\]]*;(\d{1,10})\]", re.I)


def dc_gpo_shape(res: dict) -> dict:
    """Which GPOs apply to the domain controllers (links of the domain and of every OU above the DCs; disabled links,
    GPOs with disabled computer settings and blocked inheritance respected; site links are not read)."""
    gpos = {}
    for g in res.get("gpos", []):
        guid = ((g["attrs"].get("cn") or [""])[0] or g["dn"].split(",")[0].split("=", 1)[-1]).lower()
        fl = (g["attrs"].get("flags") or ["0"])[0]
        gpos[guid] = {"name": (g.get("raw") or {}).get("displayName") or " ".join(g["attrs"].get("displayName") or []) or guid,
                      "computer_off": str(fl).isdigit() and bool(int(fl) & 2)}
    links = {}
    for o in res.get("domain", []) + res.get("gpo_ous", []):
        raw = (o.get("raw") or {}).get("gPLink") or " ".join(o["attrs"].get("gPLink") or [])
        opt = (o["attrs"].get("gPOptions") or ["0"])[0]
        links[_dn_norm(o["dn"])] = {"links": [(g.lower(), int(n)) for g, n in _GPLINK.findall(raw)],
                                    "block": str(opt).isdigit() and int(opt) == 1, "domain": o in res.get("domain", [])}
    dcs = []
    for d in res.get("dcs", []):
        dn = _dn_norm(d["dn"])
        parts = dn.split(",")
        # containers from the DC upwards: the OU of the DC first (highest precedence), the domain last
        chain = [",".join(parts[i:]) for i in range(1, len(parts)) if ",".join(parts[i:]) in links]
        applied, blocked = [], False
        for c in chain:
            for guid, n in links[c]["links"]:
                if n & 1:                                       # link disabled
                    continue
                if blocked and not n & 2:                       # inheritance blocked below, link not enforced
                    continue
                g = gpos.get(guid, {"name": guid, "computer_off": False})
                if not g["computer_off"]:
                    applied.append({"guid": guid, "name": g["name"], "at": c.split(",")[0], "enforced": bool(n & 2)})
            blocked = blocked or links[c]["block"]
        dcs.append({"name": (d["attrs"].get("dNSHostName") or [parts[0][3:]])[0],
                    "os": (d.get("raw") or {}).get("operatingSystem") or " ".join(d["attrs"].get("operatingSystem") or []),
                    "gpos": applied})
    return {"dcs": dcs}


_LMCOMPAT = re.compile(r"^\s*MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel\s*=\s*\d+\s*,\s*(\d+)",
                       re.I | re.M)


def parse_gpttmpl(raw: bytes) -> int | None:
    """GptTmpl.inf (UTF-16 with BOM, sometimes UTF-8) -> LmCompatibilityLevel set by this GPO, or None."""
    for enc in ("utf-16", "utf-8-sig", "latin-1"):
        try:
            txt = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        m = _LMCOMPAT.search(txt)
        if m:
            return int(m.group(1))
        if "[Unicode]" in txt or "[Version]" in txt or "Registry Values" in txt:
            return None
    return None


def sysvol_lmcompat(r, cfg: dict, creds: dict, shape: dict) -> dict:
    """Reads GptTmpl.inf of every GPO that applies to a DC from SYSVOL (smbclient, read only) -> LmCompatibilityLevel."""
    if not tool_path("smbclient"):
        return {**shape, "error": "smbclient missing (apt install smbclient) – SYSVOL not readable"}
    dc, dom = cfg["ad"].get("dc_ip"), cfg["ad"].get("domain", "")
    guids = sorted({g["guid"] for d in shape.get("dcs", []) for g in d["gpos"]})
    values, errors = {}, {}
    auth = secret_file(r.runtime / "smb", f"username = {creds['AUDIT_USER']}\npassword = {creds['AUDIT_PASS']}\ndomain = {dom}")
    try:
        for guid in guids:
            if not re.fullmatch(r"\{[0-9a-f-]{36}\}", guid):
                continue
            local = r.runtime / f"gpt-{guid.strip('{}')}.inf"
            rel = f"{dom}\\Policies\\{guid}\\MACHINE\\Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf"
            txt = r.run(f"smbclient_gpttmpl_{guid.strip('{}')[:8]}",
                        ["smbclient", f"//{dc}/SYSVOL", "-A", str(auth), "-c", f'get "{rel}" "{local}"'],
                        timeout=60, env={"LC_ALL": "C", "LANG": "C"}, redact=[creds["AUDIT_PASS"]], ok_rc=(0, 1))
            if local.exists():
                values[guid] = parse_gpttmpl(local.read_bytes())
                local.unlink(missing_ok=True)
            elif re.search(r"NT_STATUS_OBJECT_(NAME|PATH)_NOT_FOUND", txt or ""):
                values[guid] = None                             # GPO without security settings
            else:
                errors[guid] = next((ln.strip() for ln in (txt or "").splitlines() if "NT_STATUS" in ln), "not readable")[:160]
    finally:
        auth.unlink(missing_ok=True)
    for d in shape.get("dcs", []):
        for g in d["gpos"]:
            g["level"] = values.get(g["guid"])
            if g["guid"] in errors:
                g["error"] = errors[g["guid"]]
    return shape

LDAP_KRBTGT_META = ("(sAMAccountName=krbtgt)", ["msDS-ReplAttributeMetaData", "msDS-KeyVersionNumber"])


def ldap3_objects(entries) -> list:
    """ldap3 search entries -> [{dn, attrs: {name: [text]}, raw: {name: text}}] (the shape of parse_nxc_query).
    Uses the raw LDAP values: without the schema ldap3 would return untyped lists."""
    objs = []
    for e in entries:
        if e.get("type") != "searchResEntry":
            continue
        at = {k: [v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v) for v in vals]
              for k, vals in (e.get("raw_attributes") or {}).items() if vals}
        objs.append({"dn": e.get("dn", ""), "attrs": at, "raw": {k: " ".join(v) for k, v in at.items()}})
    return objs


def _short_text(s, limit: int = 120) -> str:
    return " ".join(str(s or "")[:limit * 10].split())[:limit]


def ad_accounts_shape(cfg: dict, res: dict, via: str) -> dict:
    """NWATCH-057 to 060, 062 and 063: accounts and settings from LDAP. The text fields are only searched: the result holds the
    account and the name of the field, never the text."""
    def first(o, k, default=""):
        return (o["attrs"].get(k) or [default])[0]

    def name(o):
        return _short_text((o.get("raw") or {}).get("sAMAccountName") or first(o, "sAMAccountName", o["dn"]), 255)
    out: dict = {}
    only3 = {"error": "only with the ldap3 client (ad.ldap_client: ldap3)", "not_checked": True}
    if "asrep" in res:
        out["asrep"] = sorted({name(o) for o in res["asrep"]}, key=str.lower)
    if "weakflags" in res:
        fl = {name(o): int(first(o, "userAccountControl", "0") or 0) for o in res["weakflags"]}
        out["weak_flags"] = [{"user": u, "uac": n, "flags": [t for b, t in WEAK_FLAGS.items() if n & b]}
                             for u, n in sorted(fl.items(), key=lambda x: x[0].lower()) if any(n & b for b in WEAK_FLAGS)]
    if "texts" in res:
        hits = []
        for o in res["texts"]:
            fields = [k for k in ("description", "info", "comment") if any(sysvol.text_has_password(t) for t in o["attrs"].get(k) or [])]
            if fields:
                hits.append({"user": name(o), "fields": fields})
        out["text_passwords"] = {"accounts": sorted(hits, key=lambda x: x["user"].lower()), "searched": len(res["texts"])}
    elif S.want(cfg, "059"):
        out["text_passwords"] = only3
    if "laps" in res:
        pcs = []
        for o in res["laps"]:
            a = o["attrs"]
            if any(x.lower().startswith("msclustervirtualserver/") for x in a.get("servicePrincipalName") or []):
                continue                                        # name of a cluster, no machine with a local administrator
            pcs.append({"name": _short_text(first(o, "dNSHostName") or o["dn"].split(",")[0][3:], 255),
                        "os": _short_text((o.get("raw") or {}).get("operatingSystem") or " ".join(a.get("operatingSystem") or [])),
                        "lastlogon": _filetime(first(o, "lastLogonTimestamp")),
                        "laps": "new" if first(o, "msLAPS-PasswordExpirationTime", "0") not in ("", "0") else
                                "old" if first(o, "ms-Mcs-AdmPwdExpirationTime", "0") not in ("", "0") else "",
                        "hybrid": bool(a.get("userCertificate"))})
        out["laps"] = {"computers": sorted(pcs, key=lambda x: x["name"].lower())}
    elif S.want(cfg, "060"):
        out["laps"] = only3
    if S.want(cfg, "062", "063"):
        d = next((o for o in res.get("domain", []) if o["attrs"].get("minPwdLength")), None)
        num = lambda k: int(first(d, k)) if re.fullmatch(r"-?\d+", str(first(d, k))) else None  # noqa: E731
        out["pw_policy"] = {"min_length": num("minPwdLength"), "lockout": num("lockoutThreshold"),
                            "properties": num("pwdProperties"), "history": num("pwdHistoryLength")} if d else \
            {"error": "password policy of the domain not readable"}
    if S.want(cfg, "055", "056"):
        out["gpo_names"] = {}
        for g in res.get("gpos", []):
            guid = (first(g, "cn") or g["dn"].split(",")[0].split("=", 1)[-1]).lower()
            out["gpo_names"][guid] = _short_text((g.get("raw") or {}).get("displayName") or " ".join(g["attrs"].get("displayName") or []))
    return out


def ldap_shape(r: Runner, cfg: dict, creds: dict, res: dict, krbtgt_meta, via: str) -> dict:
    """Query results of either client -> the LDAP part of result.json.
    res: {query name: [{dn, attrs: {name: [text values]}, raw: {name: text}}]}; krbtgt_meta(): text with the
    replication metadata of krbtgt (only asked for when pwdLastSet is 0 or unreadable)."""
    def first(o, k, default=None):
        return (o["attrs"].get(k) or [default])[0]
    out: dict = {"via": via}
    for o in res.get("domain", []):
        v = first(o, "ms-DS-MachineAccountQuota")
        if v is not None and str(v).lstrip("-").isdigit():
            out["maq"] = int(v)
    if res.get("krbtgt"):
        out["krbtgt_raw"] = first(res["krbtgt"][0], "pwdLastSet", "")
        out["krbtgt_pwdlastset"] = _filetime(out["krbtgt_raw"])
    out["kerberoastable"] = [{"user": first(o, "sAMAccountName", "?"), "spn": first(o, "servicePrincipalName", ""),
                              "pwdlastset": "", "enctypes": None} for o in res.get("spn", [])]
    out["unconstrained"] = [first(o, "sAMAccountName", o["dn"]) for o in res.get("unconstrained", [])]
    out["mssql_spns"] = sorted({s for o in res.get("mssql", []) for s in o["attrs"].get("servicePrincipalName", [])
                                if s.lower().startswith("mssqlsvc/")})
    if S.want(cfg, "038"):                                   # not asked -> no key: that part of NWATCH-038 stays as it was
        out["computers"] = []
    for o in res.get("computers", []):
        a, raw = o["attrs"], o.get("raw", {})
        out["computers"].append({
            # a computer may write these attributes of its own account: one line, limited length
            "name": _short_text((a.get("dNSHostName") or [o["dn"].split(",")[0].replace("CN=", "")])[0], 255),
            "os": _short_text(raw.get("operatingSystem") or " ".join(a.get("operatingSystem") or [])),
            "version": _short_text(raw.get("operatingSystemVersion") or " ".join(a.get("operatingSystemVersion") or [])),
            "lastlogon": _filetime((a.get("lastLogonTimestamp") or [""])[0]),
        })
    out.update(ad_accounts_shape(cfg, res, via))
    if not S.want(cfg, "050", "051", "061"):
        out["tier0"] = out["ntlmv1"] = {"error": "not part of this scan", "not_checked": True}
    elif via == "ldap3":
        out["tier0"] = tier0_shape(res)
        out["ntlmv1"] = dc_gpo_shape(res)
    else:   # NetExec splits multi-valued attributes at spaces – group DNs cannot be read reliably
        out["tier0"] = out["ntlmv1"] = {"error": "only with the ldap3 client (ad.ldap_client: ldap3)", "not_checked": True}
    if S.want(cfg, "011") and not out.get("krbtgt_pwdlastset"):
        # pwdLastSet = 0 means "change password at next logon" – the real change date is then in the
        # replication metadata of the attribute unicodePwd (like repadmin /showobjmeta)
        meta = krbtgt_meta() or ""
        m = re.search(r"<pszAttributeName>unicodePwd</pszAttributeName>.*?<ftimeLastOriginatingChange>([^<]+)<",
                      meta, re.S)
        if m:
            try:
                out["krbtgt_pwdlastset"] = datetime.fromisoformat(m.group(1).strip().replace("Z", "+00:00")).isoformat()
                out["krbtgt_via"] = "replication metadata (unicodePwd)"
                if out.get("krbtgt_raw") in ("0", 0):
                    out["krbtgt_note"] = "pwdLastSet is 0 (\"change password at next logon\" is set)"
            except ValueError:
                pass
        kv = re.search(r"msDS-KeyVersionNumber\s+(\d+)", meta)
        if kv:
            out["krbtgt_kvno"] = int(kv.group(1))
    if S.want(cfg, "011") and not out.get("krbtgt_pwdlastset"):
        # SAMR queryuser returns "Password last set Time" reliably
        rpc = krbtgt_rpcclient(r, cfg, creds)
        if rpc:
            out["krbtgt_pwdlastset"], out["krbtgt_via"] = rpc, "rpcclient queryuser"
    if (S.want(cfg, "012") and "maq" not in out) or (S.want(cfg, "011") and not out.get("krbtgt_pwdlastset")):
        out["warn"] = "MAQ or krbtgt not readable – check raw/ldap*.txt / raw/nxc_ldap_query_*.txt"
        r.log("  ! " + out["warn"])
    return out


def ldap_collect_nxc(r: Runner, cfg: dict, creds: dict) -> dict | None:
    """LDAP queries via NetExec (only with ad.unverified_ldap_tools: [nxc] – n8watch cannot verify its TLS)."""
    nxc = nxc_bin()
    user, pw = creds.get("AUDIT_USER", ""), creds.get("AUDIT_PASS", "")
    dc, dom = cfg["ad"].get("dc_ip"), cfg["ad"].get("domain", "")
    if not (nxc and user and pw and dc):
        return None
    base = [nxc, "ldap", dc, "-u", user, "-p", pw, "-d", dom]
    res = {}
    for name, (flt, attrs) in LDAP_QUERIES.items():
        if not S.want(cfg, *QUERY_CHECKS[name]) or name in LDAP3_ONLY:
            continue
        txt = r.run(f"nxc_ldap_query_{name}", base + ["--query", flt, " ".join(attrs)], redact=[pw])
        if "[-]" in txt and "Response for object" not in txt:
            err = next((l.strip() for l in txt.splitlines() if "[-]" in l), "nxc ldap failed")
            return {"error": f"nxc ldap --query: {err[-200:]}"}
        res[name] = parse_nxc_query(txt)
    out = ldap_shape(r, cfg, creds, res, lambda: r.run("nxc_ldap_query_krbtgt_meta", base + [
        "--query", LDAP_KRBTGT_META[0], " ".join(LDAP_KRBTGT_META[1])], redact=[pw]), via="nxc")
    write_private((r.raw / "ldap.json"), json.dumps(out, indent=2, default=str))
    return out


# includes German month names (rpcclient with a German locale)
_MON = {"jan": 1, "feb": 2, "mar": 3, "mär": 3, "apr": 4, "may": 5, "mai": 5, "jun": 6, "jul": 7,
        "aug": 8, "sep": 9, "oct": 10, "okt": 10, "nov": 11, "dec": 12, "dez": 12}


def parse_rpc_time(txt: str) -> str | None:
    """'Password last set Time   :	Tue, 12 May 2026 10:00:00 CEST' -> ISO (UTC accurate to ±2 h, enough for days)."""
    m = re.search(r"Password last set Time\s*:\s*\w+,\s*(\d{1,2})\s+(\w+)\s+(\d{4})\s+(\d{2}):(\d{2}):(\d{2})", txt)
    if not m:
        return None
    mon = _MON.get(m.group(2)[:3].lower())
    if not mon or m.group(3) == "1970":
        return None
    return datetime(int(m.group(3)), mon, int(m.group(1)), int(m.group(4)), int(m.group(5)),
                    int(m.group(6)), tzinfo=timezone.utc).isoformat()


def krbtgt_rpcclient(r: Runner, cfg: dict, creds: dict) -> str | None:
    """SAMR query (rpcclient queryuser krbtgt) – read only. Password via an auth file, not in the process list."""
    if not tool_path("rpcclient"):
        r.log("  ! rpcclient missing (apt install smbclient) – krbtgt cannot be checked via SAMR")
        return None
    dc, dom = cfg["ad"].get("dc_ip"), cfg["ad"].get("domain", "")
    auth = secret_file(r.runtime / "rpc", f"username = {creds['AUDIT_USER']}\npassword = {creds['AUDIT_PASS']}\ndomain = {dom}")
    try:
        txt = r.run("rpcclient_krbtgt", ["rpcclient", "-A", str(auth), "-c", "queryuser krbtgt", dc],
                    timeout=60, env={"LC_ALL": "C", "LANG": "C"}, redact=[creds["AUDIT_PASS"]])
    finally:
        auth.unlink(missing_ok=True)
    return parse_rpc_time(txt)


def unverified_tool_allowed(cfg: dict, tool: str) -> tuple[bool, str]:
    """Tools that cannot verify the DC certificate. certipy (ADCS checks) runs by default; NetExec LDAP does not
    (the ldap3 path verifies the DC). ad.unverified_ldap_tools overrides the default: [] = none, [certipy, nxc] = both."""
    ad = cfg.get("ad") or {}
    allowed = [str(x).lower() for x in (ad["unverified_ldap_tools"] if "unverified_ldap_tools" in ad else ["certipy"]) or []]
    if tool.lower() in allowed:
        src = "ad.unverified_ldap_tools" if "unverified_ldap_tools" in ad else "default"
        return True, f"{tool}: LDAP transport not verified (DC certificate not checked) – allowed ({src})"
    return False, f"{tool} not run: LDAP transport cannot be verified – not listed in ad.unverified_ldap_tools"


def ldap_transport(cfg: dict) -> tuple[str, str]:
    """How the ldap3 path may talk to the DC -> (mode, reason). Matrix:
    LDAPS with a verified certificate (ad.ldaps_ca) – allowed (default with a CA);
    LDAP 389 + StartTLS with a verified certificate (ad.ldap_starttls: true) – allowed;
    unprotected LDAP – refused, unless ad.ldap_insecure: true (warning in the run log and in the result).
    An invalid certificate always fails; there is no fallback between the modes."""
    ad = cfg.get("ad") or {}
    if ad.get("ldaps_ca"):
        if not ad.get("dc_name"):
            return "refused", "ad.dc_name missing – the name in the DC certificate is needed to verify it"
        return ("starttls", "LDAP 389 + StartTLS, certificate and name verified") if ad.get("ldap_starttls") else \
               ("ldaps", "LDAPS 636, certificate and name verified")
    if ad.get("ldap_insecure"):
        return "insecure", "unprotected LDAP 389 (NTLM, no TLS) – explicitly allowed by ad.ldap_insecure"
    return "refused", "LDAP without a verified certificate refused – set ad.ldaps_ca (CA of the domain)"


# LDAP channel binding (RFC 5929 tls-server-end-point, MS-NLMP MsvAvChannelBindings). DCs with
# "LDAP server channel binding token requirements = Always" refuse an NTLM bind over TLS without it (80090346);
# ldap3 2.9 does not send one. The token is computed from the DC certificate that ldap3 has already verified
# (CA + name), so it binds the logon to exactly that TLS connection.
_NTLM_LOCK = threading.Lock()


def tls_channel_binding(der: bytes) -> bytes:
    """MD5 of the gss_channel_bindings_struct for tls-server-end-point: the certificate hash uses SHA-256, or the
    certificate's own signature hash when that is SHA-384/512 (RFC 5929 4.1)."""
    import hashlib
    import struct
    algo = hashlib.sha256
    try:
        from cryptography import x509
        h = x509.load_der_x509_certificate(der).signature_hash_algorithm
        if h is not None and h.name in ("sha384", "sha512"):
            algo = getattr(hashlib, h.name)
    except Exception:  # noqa: BLE001 – without python3-cryptography: SHA-256 (what AD CS certificates use)
        pass
    app = b"tls-server-end-point:" + algo(der).digest()
    # initiator addrtype/address length, acceptor addrtype/address length: all 0; then application data
    return hashlib.md5(b"\0" * 16 + struct.pack("<I", len(app)) + app).digest()


def add_channel_binding(target_info: bytes, cbt: bytes) -> bytes:
    """Target info from the NTLM challenge with MsvAvChannelBindings (type 10) set to cbt, ending with MsvAvEOL."""
    import struct
    out, i = b"", 0
    while i + 4 <= len(target_info):
        t, ln = struct.unpack("<HH", target_info[i:i + 4])
        if t == 0:
            break
        if t != 10:
            out += target_info[i:i + 4 + ln]
        i += 4 + ln
    return out + struct.pack("<HH", 10, len(cbt)) + cbt + struct.pack("<HH", 0, 0)


def ntlm_bind_with_cbt(conn, der: bytes | None) -> bool:
    """conn.bind() (NTLM) with the channel binding token of the TLS connection; der = DC certificate (None: no TLS)."""
    from ldap3.utils import ntlm as ntlm_mod
    if not der:
        return conn.bind()
    cbt = tls_channel_binding(der)
    base = ntlm_mod.NtlmClient

    class CbtNtlmClient(base):
        def compute_nt_response(self):
            if self.server_target_info_raw is not None:
                self.server_target_info_raw = add_channel_binding(self.server_target_info_raw, cbt)
            return super().compute_nt_response()

    with _NTLM_LOCK:          # ldap3 looks NtlmClient up in its module at bind time
        ntlm_mod.NtlmClient = CbtNtlmClient
        try:
            return conn.bind()
        finally:
            ntlm_mod.NtlmClient = base


class ReadOnlyError(RuntimeError):
    pass


def refuse_ldap_writes(conn) -> None:
    """n8watch only reads. ldap3's own read_only refuses modify, delete and rename, but not add and not the extended
    operations (e.g. password change) – those are refused here. StartTLS is the only extended operation left."""
    ext = type(conn).__dict__.get("extended")

    def refuse(*_a, **_k):
        raise ReadOnlyError("n8watch never writes to Active Directory")

    def extended(name, *a, **k):
        if name != "1.3.6.1.4.1.1466.20037" or ext is None:
            refuse()
        return ext(conn, name, *a, **k)
    conn.add = conn.modify = conn.delete = conn.modify_dn = refuse
    conn.extended = extended


def ldap_collect(r: Runner, cfg: dict, creds: dict) -> dict | None:
    user, pw = creds.get("AUDIT_USER", ""), creds.get("AUDIT_PASS", "")
    dc, dom = cfg["ad"].get("dc_ip"), cfg["ad"].get("domain", "")
    if not (user and pw and dc):
        return None
    if (cfg["ad"].get("ldap_client") or "ldap3") == "nxc":
        ok, why = unverified_tool_allowed(cfg, "nxc")
        if not ok:
            r.log("  ! " + why)
            return {"error": why, "transport": "refused", "not_checked": True}
        if not nxc_bin():
            return {"error": "NetExec missing", "not_checked": True}
        res = ldap_collect_nxc(r, cfg, creds)
        if isinstance(res, dict):
            res["transport"] = "NetExec (LDAP certificate/signing not verified by n8watch – enabled by ad.unverified_ldap_tools)"
        return res
    try:
        import ldap3
    except ImportError:
        r.log("  ! python3-ldap3 missing (apt install python3-ldap3)")
        return {"error": "python3-ldap3 not installed"}
    netbios = dom.split(".")[0].upper()
    conn, last_err = None, ""
    mode, why = ldap_transport(cfg)
    if mode == "refused":
        r.log("  ! " + why)
        return {"error": why, "transport": "refused"}
    if mode == "insecure":
        r.log("  ! WARNING: " + why)
    import ssl
    ca = cfg["ad"].get("ldaps_ca")
    try:
        tls = ldap3.Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=ca, valid_names=[cfg["ad"]["dc_name"]],
                        version=ssl.PROTOCOL_TLS_CLIENT) if ca else None
        port = 636 if mode == "ldaps" else 389
        srv = ldap3.Server(dc, port=port, use_ssl=mode == "ldaps", tls=tls, get_info=ldap3.DSA, connect_timeout=10)
        conn = ldap3.Connection(srv, user=f"{netbios}\\{user}", password=pw, authentication=ldap3.NTLM,
                                auto_bind=False, receive_timeout=30, read_only=True)
        refuse_ldap_writes(conn)
        conn.open()                                   # LDAPS: TLS handshake, certificate + name verified here
        if mode == "starttls" and not conn.start_tls():
            raise RuntimeError(f"StartTLS failed: {conn.result.get('description')}")
        der = conn.socket.getpeercert(binary_form=True) if mode in ("ldaps", "starttls") else None
        if not ntlm_bind_with_cbt(conn, der):
            res_ = conn.result or {}
            raise RuntimeError(f"bind refused: {res_.get('description')} {str(res_.get('message', ''))[:120]}".strip())
    except Exception as e:  # noqa: BLE001 – an invalid certificate ends here; there is no fallback
        last_err = f"{mode}: {e}"
        r.log(f"  ! LDAP bind failed ({last_err})")
        return {"error": f"LDAP bind failed: {last_err}", "transport": mode}
    base = conn.server.info.other.get("defaultNamingContext", [""])[0]

    def search(flt, attrs):
        """-> [{dn, attrs: {name: [text]}, raw: {name: text}}] like parse_nxc_query: raw LDAP values as text,
        so both clients feed the same evaluation (ldap3 without the schema would return untyped lists)."""
        objs = ldap3_objects(conn.extend.standard.paged_search(base, flt, attributes=attrs, paged_size=500,
                                                               generator=True))
        end = conn.result or {}                          # ldap3 ends the list without a word when the DC refuses a page
        if end.get("result") != 0:
            raise QueryRefused(f"the domain controller refused the query ({end.get('description') or 'no result code'})")
        return objs

    def krbtgt_meta():
        objs = search(*LDAP_KRBTGT_META)
        if not objs:
            return ""
        a_ = objs[0]["attrs"]
        return (f"msDS-KeyVersionNumber {(a_.get('msDS-KeyVersionNumber') or [''])[0]}\n"
                + "\n".join(a_.get("msDS-ReplAttributeMetaData") or []))

    try:
        res, refused = {}, {}
        for name, (flt, attrs) in LDAP_QUERIES.items():
            if S.want(cfg, *QUERY_CHECKS[name]):
                try:
                    res[name] = search(flt, attrs)
                except QueryRefused as e:
                    if name not in OWN_RESULT:           # several checks read it: no result is better than a wrong one
                        raise
                    refused[name] = str(e)
                    r.log(f"  ! LDAP query {name}: {e}")
        out = ldap_shape(r, cfg, creds, res, krbtgt_meta, via="ldap3")
        out.update({OWN_RESULT[name]: {"error": why_} for name, why_ in refused.items()})
    except Exception as e:  # noqa: BLE001 – connection lost or unusable values: the other steps go on
        r.log(f"  ! LDAP queries not completed ({type(e).__name__}: {str(e)[:160]})")
        return {"error": f"LDAP queries not completed: {type(e).__name__}: {str(e)[:160]}", "transport": mode}
    finally:
        try:
            conn.unbind()
        except Exception:  # noqa: BLE001 – the connection may be gone already
            pass
    if S.want(cfg, "051") and isinstance(out.get("ntlmv1"), dict) and "error" not in out["ntlmv1"]:
        try:
            out["ntlmv1"] = sysvol_lmcompat(r, cfg, creds, out["ntlmv1"])
        except Exception as e:  # noqa: BLE001 – the other LDAP results stay valid
            out["ntlmv1"] = {**out["ntlmv1"], "error": f"SYSVOL: {e}"}
    out["transport"] = mode if mode != "insecure" else "insecure (ad.ldap_insecure)"
    write_private((r.raw / "ldap.json"), json.dumps(out, indent=2, default=str))
    return out


def sysvol_passwords(r: Runner, cfg: dict, creds: dict, ldap: dict | None) -> dict | None:
    """NWATCH-055/056: passwords in GPOs and logon scripts (sysvol.py) – does not need the LDAP part of the step."""
    return sysvol.collect(r, cfg, creds, lambda n: S.want(cfg, n), lambda raw: parse_xml_limited(raw, sysvol.MAX_FILE),
                          (ldap or {}).get("gpo_names"))


# ---------------------------------------------------------------------------
# AD CS (certipy find, read-only)
# ---------------------------------------------------------------------------
def certipy_collect(r: Runner, cfg: dict, creds: dict) -> dict | None:
    cb = certipy_bin()
    user, pw = creds.get("AUDIT_USER", ""), creds.get("AUDIT_PASS", "")
    dc, dom = cfg["ad"].get("dc_ip"), cfg["ad"].get("domain", "")
    if not (cb and user and pw and dc):
        return None
    ok, why = unverified_tool_allowed(cfg, "certipy")
    if not ok:
        r.log("  ! " + why)
        return {"error": why, "not_checked": True}
    # the password goes to certipy's getpass prompt via stdin (no controlling terminal) – never on the command line
    out = r.run("certipy_find", [cb, "find", "-u", f"{user}@{dom}", "-dc-ip", dc,
                                 "-vulnerable", "-json", "-output", "certipy"], stdin_secret=pw, timeout=900, cwd=r.raw)
    files = sorted(glob.glob(str(r.raw / "certipy*.json")) + glob.glob(str(r.raw / "*Certipy*.json")))
    if not files:
        if re.search(r"EOFError|getpass|Password:\s*$", out or "", re.M):
            return {"error": "certipy did not take the password from stdin (version?) – ADCS check not run", "not_checked": True}
        return {"error": "certipy returned no JSON (see raw/certipy_find.txt)"}
    data = load_json_limited(files[0])
    if data is None:
        return {"error": "certipy JSON too large, too deeply nested or invalid – ignored"}
    vulns: dict = {}

    def walk(node, ctx_name=""):
        if isinstance(node, dict):
            name = node.get("Template Name") or node.get("CA Name") or ctx_name
            for k, v in node.items():
                if "Vulnerabilities" in k and isinstance(v, dict):
                    for esc in v:
                        vulns.setdefault(esc.upper(), []).append(name)
                else:
                    walk(v, name)
        elif isinstance(node, list):
            for i in node:
                walk(i, ctx_name)
    walk(data)
    return {"vulns": {k: sorted(set(v)) for k, v in vulns.items()},
            "transport": "certipy (LDAP certificate not verified by n8watch – enabled by ad.unverified_ldap_tools)"}


# ---------------------------------------------------------------------------
# MSSQL: instance list + EPA (RelayInformer, read-only logon tests, no relay)
# ---------------------------------------------------------------------------
def parse_mssql_spns(spns: list[str]) -> list[tuple[str, int]]:
    """MSSQLSvc/host.domain:1433 -> (host, 1433). Instance name SPNs (host:INST) have no port."""
    res = set()
    for s in spns:
        m = re.match(r"^MSSQLSvc/([^:/]+):(\d+)$", s.strip(), re.I)
        if m:
            res.add((m.group(1).lower(), int(m.group(2))))
    return sorted(res)


def sql_browser(r: Runner, hosts: list[str], tries: int = 2, timeout: float = 1.5) -> dict:
    """Queries the SQL Server Browser (UDP 1434) directly (like msf mssql_ping).
    Finds named instances on dynamic ports (e.g. 50211) that neither top ports nor SPNs cover.
    Sends one 1-byte packet per host (CLNT_UCAST_EX). -> {ip: [{"instance", "port", "version"}]}"""
    from concurrent.futures import ThreadPoolExecutor

    def ask(ip):
        for _ in range(tries):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as so:
                    so.settimeout(timeout)
                    so.connect((ip, 1434))          # only answers of this host count
                    so.send(b"\x03")
                    data = so.recv(65535)
                txt = data[3:].decode("latin-1", "replace")
                out = []
                for block in txt.split(";;"):
                    f = block.split(";")
                    kv = {f[i].lower(): f[i + 1] for i in range(0, len(f) - 1, 2)}
                    # untrusted answer: only real port numbers (the list itself is limited in mssql_instances)
                    if re.fullmatch(r"[0-9]{1,5}", kv.get("tcp") or "") and 1 <= int(kv["tcp"]) <= 65535:
                        out.append({"instance": kv.get("instancename", ""), "port": int(kv["tcp"]),
                                    "version": kv.get("version", "")})
                return ip, out, txt
            except (OSError, ValueError):
                continue
        return ip, None, ""

    t0 = time.time()
    if r.ui:
        r.ui.cmd_start("sql_browser", f"SQL Browser query UDP 1434 to {len(hosts)} hosts")
    res, lines = {}, []
    with ThreadPoolExecutor(max_workers=32) as ex:
        for ip, out, txt in ex.map(ask, hosts):
            if out is None:
                continue
            lines.append(f"{ip}: {txt}")
            if out:
                res[ip] = out
    write_private((r.raw / "sql_browser.txt"), "\n".join(lines) + "\n")
    if r.ui:
        r.ui.cmd_end("sql_browser", time.time() - t0)
    return res


MSSQL_MAX_REPORTED = 16         # instances per host taken from what the host itself reports (SQL Browser)
MSSQL_BUDGET_MINUTES = 60       # default for mssql_epa.budget_minutes


def mssql_instances(data: dict, cfg: dict) -> dict:
    """Collects MSSQL instances from the port scan, SQL Browser (ms-sql-info) and AD SPNs.
    A host's own answer can list any number of ports: at most MSSQL_MAX_REPORTED of them are taken per host, the rest
    is counted in "capped" (the host then counts as not completely checked).
    -> {"targets": [{ip, port, sources}], "out_of_scope": [...], "unresolved": [...], "capped": {ip: number}}"""
    inc, exc = cfg["scope"]["include"], cfg["scope"].get("exclude") or []
    found: dict = {}

    reported: dict = {}         # ip -> ports known only from the host's own answer
    capped: dict = {}

    def add(ip, port, src):
        if 1 <= int(port) <= 65535:
            found.setdefault((ip, int(port)), set()).add(src)

    def add_reported(ip, port, src):
        port = int(port)
        if not 1 <= port <= 65535:
            return
        mine = reported.setdefault(ip, set())
        if (ip, port) not in found:
            if len(mine) >= MSSQL_MAX_REPORTED:
                capped.setdefault(ip, set()).add(port)
                return
            mine.add(port)
        add(ip, port, src)

    for ip, h in (data.get("hosts") or {}).items():
        for p, info in h.get("ports", {}).items():
            num, proto = p.split("/")
            if proto == "tcp" and (num == "1433" or info.get("service") in ("ms-sql-s", "mssql")):
                add(ip, num, "portscan")
    for ip, h in (data.get("udp_hosts") or {}).items():
        texts = list(h.get("hostscripts", {}).values())
        texts += [s for pi in h.get("ports", {}).values() for s in pi.get("scripts", {}).values()]
        for t in texts:
            for m in re.finditer(r"TCP port:\s*([0-9]{1,5})\b", t):
                add_reported(ip, m.group(1), "sql-browser")
    for ip, insts in (data.get("sql_browser") or {}).items():
        for i in insts:
            add_reported(ip, i["port"], f"sql-browser:{i['instance'] or 'MSSQLSERVER'}")
    oos, unres = [], []
    for host, port in parse_mssql_spns((data.get("ldap") or {}).get("mssql_spns", [])):
        try:
            ips = sorted({ai[4][0] for ai in socket.getaddrinfo(host, None, socket.AF_INET)})
        except (OSError, ValueError):            # ValueError: a name that cannot be one ("a..b")
            unres.append(f"{host}:{port}")
            continue
        for ip in ips:
            if in_scope(ip, inc, exc):
                add(ip, port, f"spn:{host}")
            else:
                oos.append(f"{host}:{port} ({ip})")
    targets = [{"ip": ip, "port": port, "sources": sorted(src)}
               for (ip, port), src in sorted(found.items(), key=lambda x: (ipaddress.ip_address(x[0][0]), x[0][1]))]
    return {"targets": targets, "out_of_scope": sorted(set(oos)), "unresolved": sorted(set(unres)),
            "capped": {ip: n for ip, ps in capped.items() if (n := sum((ip, p) not in found for p in ps))}}


def mssql_open(r: Runner, inst: dict) -> list[str]:
    """Which instances accept a TCP connection – for NWATCH-021 when the EPA test (NWATCH-047) does not run: otherwise
    instances known only from SPNs or on dynamic ports would look closed. No logon, the connection is closed at once."""
    from concurrent.futures import ThreadPoolExecutor

    def one(t):
        try:
            with socket.create_connection((t["ip"], t["port"]), timeout=3):
                return f"{t['ip']}:{t['port']}"
        except OSError:
            return None
    with ThreadPoolExecutor(max_workers=16) as ex:
        res = [x for x in ex.map(one, inst["targets"]) if x]
    write_private((r.raw / "mssql_open.txt"), "\n".join(res) + "\n")
    return res


def relayinformer_broken(text: str) -> str | None:
    if "Traceback (most recent call last)" in text and ("ModuleNotFoundError" in text or "ImportError" in text):
        m = re.search(r"(ModuleNotFoundError|ImportError): (.*)", text)
        return f"RelayInformer does not start ({m.group(0)[:120] if m else 'import error'}) – run \"uv sync\" again in the RelayInformer folder"
    return None


def parse_relayinformer(text: str) -> dict:
    enc = None
    for key, val in (("TDS_ENCRYPT_REQ", "required"), ("TDS_ENCRYPT_OFF", "optional"),
                     ("TDS_ENCRYPT_NOT_SUP", "not_supported"), ("TDS_ENCRYPT_CLIENT_CERT", "client_cert")):
        if key in text:
            enc = val
    m = re.search(r"EPA setting\s*-\s*(Required|Allowed|Off|Unknown)", text)
    epa = m.group(1).lower() if m else None
    err = None
    if not epa:
        if "Prereq check failed" in text:
            err = ("logon pre-check failed – check the cause in the SQL error log at the test time (18452/18456 with state) "
                   "or with \"relayinformer -v mssql …\"; otherwise confirm EPA via the registry (ExtendedProtection)")
        m2 = re.search(r"Exception during MSSQL EPA testing:\s*(.+)", text)
        if m2:
            err = m2.group(1).strip()[:200]
        if "Prereq failed with result: other" in text and re.search(r"Fehler bei der Anmeldung|Anmeldung .*fehlgeschlagen", text):
            err = ("RelayInformer does not understand the German SQL error message (\"Fehler bei der Anmeldung für den Benutzer\""
                   " = 18456, logon itself valid) – the RelayInformer patch for German messages is needed, see references/kali-validation.md")
        if "must include domain" in text:
            err = "RelayInformer expects the user as domain/user (mssql_epa.user_format: slash)"
        if "TIMEOUT" in text:
            err = "Timeout"
        err = err or "no EPA statement in the output"
    return {"encryption": enc, "epa": epa, "error": err}


def relayinformer_cmd(cfg: dict) -> list[str] | None:
    d = (cfg.get("mssql_epa") or {}).get("relayinformer_dir", "/opt/RelayInformer/Python")
    venv_bin = Path(d) / ".venv" / "bin" / "relayinformer"
    if venv_bin.exists():
        return [str(venv_bin)]
    return None


def ri_user(user: str, dom: str, fmt: str) -> str:
    """User argument for RelayInformer. The help says "username", but the program requires "domain/username"
    (tested 12/2026: otherwise "User must include domain in format 'domain/username'")."""
    return {"plain": user, "upn": f"{user}@{dom}", "backslash": f"{dom}\\{user}",
            "slash": f"{dom}/{user}"}.get(fmt, f"{dom}/{user}")


def mssql_epa(r: Runner, cfg: dict, creds: dict, inst: dict, smb_banner: dict | None = None) -> dict | None:
    ec = cfg.get("mssql_epa") or {}
    if not ec.get("enabled", True):
        return None
    user, pw = creds.get("AUDIT_USER", ""), creds.get("AUDIT_PASS", "")
    if not (user and pw):
        return {"error": "no audit credentials", **inst}
    cmd = relayinformer_cmd(cfg)
    if not cmd:
        return {"error": "RelayInformer not installed (see references/kali-validation.md)", **inst}
    if not tool_path(cmd[0]):
        why = UNTRUSTED_TOOLS.get(cmd[0], "not executable")
        r.log(f"  ! RelayInformer not run: {why}")
        return {"error": f"RelayInformer not runnable ({why})", **inst}
    dom = cfg["ad"].get("domain", "")
    results, failed = [], []
    # EPA is checked on every instance in the scan scope by default (never the exclusions);
    # mssql_epa.only_allowlist: true restricts the logons to the authentication allowlist like the SMB checks
    if (cfg.get("mssql_epa") or {}).get("only_allowlist"):
        ok_t = [t for t in inst["targets"] if auth_allowed(t["ip"], cfg, smb_banner)]
    else:
        sc_ = cfg.get("scope") or {}
        ok_t = [t for t in inst["targets"] if in_scope(t["ip"], sc_.get("include") or [], sc_.get("exclude") or [])]
    if len(ok_t) < len(inst["targets"]):
        inst = {**inst, "auth_skipped": sorted({t["ip"] for t in inst["targets"] if t not in ok_t})}
        why = ("outside the scan scope" if not (cfg.get("mssql_epa") or {}).get("only_allowlist") else
               "outside ad.auth_scope or not in the domain" if smb_banner else
               "outside ad.auth_scope, or no SMB banner to confirm domain membership (ad.auth_members_only – run the smb step too)")
        r.log(f"  · MSSQL EPA: no logon to {len(inst['auth_skipped'])} host(s) {why}")
    if inst.get("capped"):
        r.log(f"  ! {len(inst['capped'])} host(s) report more than {MSSQL_MAX_REPORTED} instances – the rest is not tested: "
              + ", ".join(sorted(inst["capped"])[:8]))
    # time budget for the whole step; the first instance of every host comes first, so that one host with many
    # (or stalling) instances does not keep the others from being tested
    nth: dict = {}
    order = []
    for t in ok_t:
        nth[t["ip"]] = nth.get(t["ip"], 0) + 1
        order.append((nth[t["ip"]], len(order), t))
    budget = int(ec.get("budget_minutes", MSSQL_BUDGET_MINUTES)) * 60
    t0 = time.monotonic()
    for i, (_n, _i, t) in enumerate(sorted(order, key=lambda x: x[:2])):
        if time.monotonic() - t0 >= budget:
            inst = {**inst, "budget_hit": {"done": i, "total": len(order)}}
            r.log(f"  ! MSSQL EPA: time budget of {budget // 60} min used up – {i}/{len(order)} instances tested, "
                  "the rest is listed as not tested")
            break
        # no --password: RelayInformer then asks with getpass, which reads stdin without a terminal
        txt = r.run(f"relayinformer_{t['ip']}_{t['port']}",
                    cmd + ["-v", "mssql", "--target", t["ip"], "--port", str(t["port"]),
                           "--user", ri_user(user, dom, ec.get("user_format", "slash"))],
                    timeout=int(ec.get("timeout", 60)), stdin_secret=pw, env={"COLUMNS": "200"}, ok_rc=(0, 1))
        if re.search(r"EOFError|Aborted", txt or "") and "EPA setting" not in (txt or ""):
            fail = {"error": "RelayInformer did not take the password from stdin (version?) – MSSQL EPA check not run",
                    "not_checked": True}
        else:
            broken = relayinformer_broken(txt)
            fail = {"error": broken} if broken else None
        # the output also holds text of the server: one answer never decides about the others
        if fail:
            failed.append(fail)
            results.append({**t, "encryption": None, "epa": None, "error": fail["error"]})
            continue
        results.append({**t, **parse_relayinformer(txt)})
    if failed and len(failed) == len(results):         # not a single usable answer: the tool itself
        r.log("  ! " + failed[0]["error"])
        return {**failed[0], **inst}
    return {**inst, "results": results}


# ---------------------------------------------------------------------------
# Smaller checks
# ---------------------------------------------------------------------------
def wpad_lookup(cfg: dict) -> dict:
    res = {}
    for name in (f"wpad.{cfg['ad'].get('domain', '')}", "wpad"):
        try:
            res[name] = sorted({ai[4][0] for ai in socket.getaddrinfo(name, None)})
        except socket.gaierror:
            res[name] = []
    return res


def egress_smb(cfg: dict) -> dict | None:
    host = cfg["scan"].get("egress_test_host")
    if not host:
        return None
    try:
        with socket.create_connection((host, 445), timeout=6):
            return {"host": host, "open": True}
    except OSError as e:
        return {"host": host, "open": False, "error": str(e)}


def scanner_ip(dst: str = "10.0.0.1") -> str | None:
    """Own source IP towards the scope (a UDP connect sends no packet)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as so:
            so.connect((dst, 9))
            return so.getsockname()[0]
    except OSError:
        return None


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
