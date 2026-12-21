#!/usr/bin/env python3
"""Union of several pip lock files (name==version + --hash lines) for one SBOM of console and scanner core.
Same package with different versions in two files = error (exit 1): one release, one version per package."""
import re
import sys


def blocks(path):
    out, cur = {}, None
    for ln in open(path, encoding="utf-8"):
        m = re.match(r"^([A-Za-z0-9_.-]+)==(\S+)", ln)
        if m:
            cur = m.group(1).lower().replace("_", "-")
            out[cur] = {"version": m.group(2).rstrip("\\ "), "lines": [ln.rstrip("\n")]}
        elif cur and ln.startswith((" ", "\t")) and ln.strip():
            out[cur]["lines"].append(ln.rstrip("\n"))
        else:
            cur = None
    return out


def main(paths):
    merged, origin, bad = {}, {}, []
    for p in paths:
        for name, b in blocks(p).items():
            if name in merged and merged[name]["version"] != b["version"]:
                bad.append(f"{name}: {merged[name]['version']} ({origin[name]}) vs {b['version']} ({p})")
                continue
            merged.setdefault(name, b)
            origin.setdefault(name, p)
    if bad:
        print("version conflicts:\n  " + "\n  ".join(bad), file=sys.stderr)
        return 1
    for name in sorted(merged):
        b = merged[name]
        lines = b["lines"]
        if not lines[-1].endswith("\\") and len(lines) > 1:
            pass
        print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
