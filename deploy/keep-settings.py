#!/usr/bin/env python3
"""Settings of web.yaml that an administrator added by hand (scan limits, SIEM, …) survive when setup.sh or
install-sso.sh write the file again.

  python3 -I deploy/keep-settings.py <old web.yaml> <new web.yaml>

Appends every top-level block of the old file whose key the new file does not have, comments inside the block included.
Keys of the sign-in belong to the setup and are never taken over. Prints the names of the kept keys.
"""
from __future__ import annotations

import re
import sys

import yaml

OF_SETUP = {"auth", "user", "signin", "entra", "trusted_proxies", "allowed_hosts"}


def blocks(text: str) -> dict:
    """{top-level key: its lines}"""
    out: dict = {}
    key = None
    for line in text.splitlines():
        m = re.match(r"([A-Za-z_][\w-]*)\s*:", line)
        if m:
            key = m.group(1)
            out[key] = [line]
        elif key and (line.startswith((" ", "\t", "-", "}", "]")) or not line.strip()):
            out[key].append(line)
        else:
            key = None
    return {k: "\n".join(v).rstrip() for k, v in out.items()}


def main() -> int:
    old_t, new_t = (open(p, encoding="utf-8").read() for p in sys.argv[1:3])
    old, new, parts = yaml.safe_load(old_t) or {}, yaml.safe_load(new_t) or {}, blocks(old_t)
    keep = [k for k in old if k not in new and k not in OF_SETUP]
    if not keep:
        return 0
    text = new_t.rstrip("\n") + "\n" + "".join(
        parts.get(k, "") + "\n" if k in parts else yaml.safe_dump({k: old[k]}, allow_unicode=True) for k in keep)
    if {k: v for k, v in (yaml.safe_load(text) or {}).items()} != {**new, **{k: old[k] for k in keep}}:
        text = new_t.rstrip("\n") + "\n" + yaml.safe_dump({k: old[k] for k in keep}, allow_unicode=True, sort_keys=False)
    with open(sys.argv[2], "w", encoding="utf-8") as fh:
        fh.write(text)
    print(", ".join(keep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
