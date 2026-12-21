"""Path trust for root: code and configuration that a root process runs or reads must not be changeable by other users.

A file is trusted when it and every folder above it (after resolving symlinks) belong to root and are not writable
by other users or by a group other than root. For code folders the whole tree counts (incl. __pycache__, without .git).
Used by: the systemd units (N8WATCH_STRICT=1 refuses to start), install-schedule, the n8watch-web worker.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path


def _bad(p: Path) -> str:
    try:
        st = os.lstat(p)
    except OSError as e:
        return f"{p}: {e.strerror}"
    if st.st_uid != 0:
        return f"{p}: owner uid {st.st_uid} (not root)"
    sticky_dir = stat.S_ISDIR(st.st_mode) and st.st_mode & stat.S_ISVTX
    if st.st_mode & stat.S_IWOTH and not sticky_dir:
        return f"{p}: writable by everyone"
    if st.st_mode & stat.S_IWGRP and st.st_gid != 0 and not sticky_dir:
        return f"{p}: writable by group {st.st_gid}"
    return ""


def problems(path, tree: bool = False, limit: int = 20000) -> list[str]:
    """Empty list = trusted. tree=True also checks everything below a folder."""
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
                p = Path(root) / name
                n += 1
                if n > limit:
                    return out + [f"{real}: more than {limit} files – not checked completely"]
                if p.is_symlink():
                    out += [f"{p} -> {x}" for x in problems(p) if x]
                    continue
                b = _bad(p)
                if b:
                    out.append(b)
                    if len(out) > 50:
                        return out
    return out


def strict() -> bool:
    return os.environ.get("N8WATCH_STRICT") == "1"


DANGEROUS_ENV = ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE", "PYTHONINSPECT", "PYTHONBREAKPOINT",
                 "PYTHONEXECUTABLE", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT")


def runtime_problems() -> list[str]:
    """The running interpreter: isolated mode, no injected search paths, every import path protected.
    Note: this runs inside n8watch itself – it catches misconfiguration; the protection against swapped code is
    that the caller (systemd unit, web worker) only starts n8watch from a checked, root-owned path."""
    import sys
    out = [f"environment variable {v} is set" for v in DANGEROUS_ENV if os.environ.get(v)]
    if not (sys.flags.isolated or sys.flags.ignore_environment):
        out.append("Python not started with -I (isolated)")
    for p in sys.path:
        if p and Path(p).exists():
            out += problems(p)
    return out
