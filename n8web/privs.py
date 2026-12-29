"""Privilege separation for the root parts (worker, import, archive).

Root is only needed to read the n8watch runs/config (root-only) and to start n8watch. Everything in the database
folder (database, job logs, archive, status file) belongs to the user who runs the web app and is written with that
user's rights (effective UID/GID switched, supplementary groups dropped). A symlink or a swapped folder there can
then never make root write, truncate or chown a file it should not touch.
"""
from __future__ import annotations

import os
import pwd
import stat
from contextlib import contextmanager
from pathlib import Path


class PrivError(SystemExit):
    pass


# ---- trust: own implementation, so nothing from the n8watch folder is loaded before that folder is checked ----
DANGEROUS_ENV = ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE", "PYTHONINSPECT", "PYTHONBREAKPOINT",
                 "PYTHONEXECUTABLE", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT")
N8WATCH_CONFIGS = ("/etc/n8watch/scope.yaml", "/etc/nightwatch/scope.yaml")   # same as n8watch.DEFAULT_CFG / LEGACY_CFG


def _bad(p: Path) -> str:
    try:
        st = os.lstat(p)
    except OSError as e:
        return f"{p}: {e.strerror}"
    if st.st_uid != 0:
        return f"{p}: owner uid {st.st_uid} (not root)"
    sticky = stat.S_ISDIR(st.st_mode) and st.st_mode & stat.S_ISVTX
    if st.st_mode & stat.S_IWOTH and not sticky:
        return f"{p}: writable by everyone"
    if st.st_mode & stat.S_IWGRP and st.st_gid != 0 and not sticky:
        return f"{p}: writable by group {st.st_gid}"
    return ""


def problems(path, tree: bool = False, limit: int = 20000) -> list[str]:
    """Empty = trusted: the file and every folder above it (symlinks resolved) belong to root and nobody else can
    write them; with tree=True everything below a folder too (incl. __pycache__, without .git)."""
    try:
        real = Path(path).resolve(strict=True)
    except OSError as e:
        return [f"{path}: {e.strerror or e}"]
    out = [b for b in (_bad(c) for c in [real, *real.parents]) if b]
    if tree and real.is_dir():
        n = 0
        for root, dirs, files in os.walk(real, followlinks=False):
            dirs[:] = [d for d in dirs if d != ".git"]
            for name in dirs + files:
                q = Path(root) / name
                n += 1
                if n > limit:
                    return out + [f"{real}: more than {limit} files – not checked completely"]
                if q.is_symlink():
                    out += [f"{q} -> {x}" for x in problems(q)]
                    continue
                b = _bad(q)
                if b:
                    out.append(b)
                    if len(out) > 50:
                        return out
    return out


def root_problems(cfg: dict, code_root: Path) -> list[str]:
    """Everything a root process of n8watch-web runs or trusts – checked BEFORE any module of the n8watch folder is
    imported: own code, n8watch, interpreter, every import path, the configuration files and the environment."""
    import sys
    out = [f"environment variable {v} is set – not allowed for root runs" for v in DANGEROUS_ENV if os.environ.get(v)]
    if not (sys.flags.isolated or sys.flags.ignore_environment):
        out.append("Python not started with -I (isolated) – start: python3 -I …/n8web.py")
    out += problems(code_root, tree=True)
    out += problems(cfg["n8watch_dir"], tree=True)
    out += problems(sys.executable)
    for p in sys.path:                       # every place an import can come from
        if p and Path(p).exists():
            out += problems(p)
    if cfg.get("_file"):
        out += problems(cfg["_file"])
    else:
        out.append("no config file: start with -c /etc/n8watch-web/worker.yaml (root-owned)")
    nc = cfg.get("n8watch_config") or next((c for c in N8WATCH_CONFIGS if Path(c).exists()), "")
    if nc:
        out += problems(nc)
    return list(dict.fromkeys(out))


class Privs:
    def __init__(self, uid: int, gid: int):
        self.uid, self.gid = uid, gid
        self.active = os.getuid() == 0 and uid != 0

    def drop(self) -> None:
        if self.active:
            os.setgroups([self.gid])
            os.setegid(self.gid)
            os.seteuid(self.uid)

    @contextmanager
    def root(self):
        """Temporarily root – only for reading root-only n8watch files and starting/stopping n8watch."""
        if not self.active:
            yield
            return
        os.seteuid(0)
        os.setegid(0)
        os.setgroups([0])
        try:
            yield
        finally:
            self.drop()


def db_owner(db: Path) -> tuple[int, int]:
    """Owner of the database folder; if it does not exist yet: the sudo user (it is created for them)."""
    d = Path(db).parent
    for p in Path(os.path.abspath(d)).parents:              # a link further up only from root (e.g. /var/run)
        if p.is_symlink() and os.lstat(p).st_uid != 0:
            raise PrivError(f"[-] {p} is a symlink that does not belong to root – refusing")
    try:
        st = os.lstat(d)
    except FileNotFoundError:
        uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
        if os.geteuid() == 0 and uid and int(uid):
            return int(uid), int(gid or uid)
        if os.getuid() == 0:
            raise PrivError(f"[-] {d} does not exist – create it first, it must belong to the web user (setup.sh does that)")
        return os.geteuid(), os.getegid()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PrivError(f"[-] {d} is not a plain folder (symlink?) – refusing")
    if st.st_uid == 0 and os.getuid() == 0:                 # there would be no rights to give up
        raise PrivError(f"[-] {d} belongs to root – it must belong to the web user, who is not root")
    return st.st_uid, st.st_gid


def enter(cfg: dict) -> Privs:
    """Called first thing by root commands: switch to the database owner, root only inside Privs.root()."""
    uid, gid = db_owner(cfg["db"])
    p = Privs(uid, gid)
    p.drop()
    return p


def foreign_files(db: Path, uid: int, limit: int = 20) -> list[str]:
    """Files in the database folder that do not belong to its owner (left over from older versions)."""
    out = []
    d = Path(db).parent
    if not d.is_dir():
        return out
    for root, dirs, files in os.walk(d, followlinks=False):
        for n in dirs + files:
            p = Path(root) / n
            try:
                if os.lstat(p).st_uid != uid:
                    out.append(str(p))
            except OSError:
                pass
            if len(out) >= limit:
                return out
    return out


def user_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)
