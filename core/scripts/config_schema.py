"""Strict schema of scope.yaml (SEC-035/038): unknown keys, wrong types and out-of-range values stop n8watch before
anything is scanned. Size limits for the scan scope (SEC-038): every network at most /16 and the whole scope at most
65 536 addresses – larger only with scope.allow_large: true (explicit approval, recorded in the run)."""
from __future__ import annotations

import ipaddress
import re

MAX_PREFIX_DEFAULT = 16
MAX_ADDRESSES_DEFAULT = 65536


class ConfigError(SystemExit):
    pass


def _net(v):
    ipaddress.ip_network(str(v), strict=False)
    return True


def _ip(v):
    ipaddress.ip_address(str(v))
    return True


def _abspath(v):
    return isinstance(v, str) and v.startswith("/") and "\n" not in v and "\0" not in v


def _hostname(v):
    return isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9-]{1,63})*", v) is not None


def _hhmm(v):
    return isinstance(v, str) and re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", v) is not None


# a spec: ("type", extra) – types: str, bool, int(lo,hi), list(item spec, max), dict(schema), map(value spec), any
S = lambda: ("str", None)                         # noqa: E731
B = lambda: ("bool", None)                        # noqa: E731
I = lambda lo, hi: ("int", (lo, hi))              # noqa: E731
L = lambda item, mx=10000: ("list", (item, mx))   # noqa: E731
D = lambda schema: ("dict", schema)               # noqa: E731
F = lambda fn, what: ("fn", (fn, what))           # noqa: E731
CH = lambda *c: ("choice", c)                     # noqa: E731
ANY = ("any", None)

SCHEMA = {
    "project": S(), "client": S(),
    "scope": D({"include": L(F(_net, "network"), 256), "exclude": L(F(_net, "network/IP"), 4096),
                "allow_large": B(), "max_addresses": I(1, 16_777_216)}),
    "ad": D({"domain": F(_hostname, "domain name"), "dc_ip": F(_ip, "IP address"), "dc_name": F(_hostname, "host name"),
             "credentials_file": F(_abspath, "absolute path"), "stale_computer_days": I(1, 3650),
             "krbtgt_max_age_days": I(1, 3650), "admin_inactive_days": I(1, 3650),
             "admin_password_max_age_days": I(1, 3650), "min_password_length": I(1, 128), "auth_scope": L(F(_net, "network/IP"), 4096),
             "auth_scope_file": F(_abspath, "absolute path"), "auth_members_only": B(), "dc_creds_check_outside_targets": B(),
             "ldap_client": CH("ldap3", "nxc"), "ldaps_ca": F(_abspath, "absolute path"), "ldap_starttls": B(),
             "ldap_insecure": B(), "unverified_ldap_tools": L(CH("nxc", "certipy"), 2)}),
    "schedule": D({"discovery": S(), "full": S(), "report": S(),
                   "windows": L(L(F(_hhmm, "HH:MM"), 2), 24)}),
    "scan": D({"segment_type": CH("client", "server"), "interface": F(lambda v: isinstance(v, str) and re.fullmatch(r"[\w.:-]{1,15}", v) is not None, "interface name"),
               "timing": CH("T0", "T1", "T2", "T3", "T4"), "max_rate": I(1, 100_000),
               "tcp_exclude_ports": L(I(1, 65535), 1000), "tcp_max_retries": I(0, 10), "host_timeout_minutes": I(1, 1440),
               "budget_minutes": D({"tcp": I(1, 10080), "udp": I(1, 10080)}), "nxc_timeout": I(1, 600),
               "nxc_max_minutes": I(1, 1440), "nxc_per_host_seconds": I(5, 3600), "nxc_workers": I(1, 64),
               "dns_discovery": B(), "dns_probe_ports": L(I(1, 65535), 100), "tcp_top_ports": I(1, 65535),
               "tcp_extra_ports": L(I(1, 65535), 65535), "udp_ports": L(I(1, 65535), 1000),
               "snmp_communities": L(F(lambda v: isinstance(v, str) and 0 < len(v) <= 64 and "\n" not in v, "community"), 50),
               "egress_test_host": F(lambda v: v in (None, "") or _hostname(v), "host name")}),
    "mssql_epa": D({"enabled": B(), "only_allowlist": B(), "relayinformer_dir": F(_abspath, "absolute path"), "timeout": I(5, 3600),
                    "budget_minutes": I(1, 1440),
                    "user_format": CH("slash", "backslash", "upn", "plain"),
                    "verified": L(D({"target": S(), "date": S(), "note": S()}), 1000)}),
    "output_dir": F(_abspath, "absolute path"), "catalog": S(), "mitigations_status": F(_abspath, "absolute path"),
    "passive": D({"enabled": B(), "min_seconds": I(0, 86400)}),
    "checks": D({"disabled": L(F(lambda v: isinstance(v, str) and re.fullmatch(r"NWATCH-\d{3}", v) is not None, "finding ID"), 200),
                 "ntlm_reflection": B(), "ssh_domain_creds": B()}),
    "paths": D({"runtime": F(_abspath, "absolute path"), "log": F(_abspath, "absolute path")}),
    "siem": D({"host": F(_hostname, "host name or IP"), "port": I(1, 65535), "transport": CH("tcp", "tls"),
               "ca": F(_abspath, "absolute path"), "server_name": S(), "spool": F(_abspath, "absolute path")}),
    "scoring": ("map", ANY),            # weights and bands (scoring.py validates its own structure)
}


def _check(v, spec, path, errs):
    t, x = spec
    if v is None and t != "fn":
        return
    if t == "any":
        return
    if t == "str":
        if not isinstance(v, str) or "\0" in v or len(v) > 1000:
            errs.append(f"{path}: text expected")
    elif t == "bool":
        if not isinstance(v, bool):
            errs.append(f"{path}: true/false expected, got {v!r}")
    elif t == "int":
        if isinstance(v, bool) or not isinstance(v, int) or not x[0] <= v <= x[1]:
            errs.append(f"{path}: whole number {x[0]}..{x[1]} expected, got {v!r}")
    elif t == "choice":
        if v not in x:
            errs.append(f"{path}: one of {', '.join(map(str, x))} expected, got {v!r}")
    elif t == "fn":
        fn, what = x
        try:
            ok = fn(v)
        except (ValueError, TypeError):
            ok = False
        if not ok:
            errs.append(f"{path}: {what} expected, got {v!r}")
    elif t == "list":
        item, mx = x
        if not isinstance(v, list):
            errs.append(f"{path}: list expected")
            return
        if len(v) > mx:
            errs.append(f"{path}: at most {mx} entries")
        for i, e in enumerate(v):
            _check(e, item, f"{path}[{i}]", errs)
    elif t == "dict":
        if not isinstance(v, dict):
            errs.append(f"{path}: section expected")
            return
        for k, e in v.items():
            if k not in x:
                errs.append(f"{path}.{k}: unknown key")
            else:
                _check(e, x[k], f"{path}.{k}", errs)
    elif t == "map":
        if not isinstance(v, dict):
            errs.append(f"{path}: section expected")


def validate(cfg: dict) -> list[str]:
    errs: list[str] = []
    if not isinstance(cfg, dict):
        return ["configuration is not a YAML mapping"]
    _check(cfg, ("dict", SCHEMA), "config", errs)
    sc = cfg.get("scope") or {}
    if not sc.get("include"):
        errs.append("config.scope.include: at least one network required")
    errs += size_problems(sc.get("include") or [], sc)
    return [e.replace("config.", "", 1) for e in errs]


def size_problems(nets: list, sc: dict) -> list[str]:
    """SEC-038: networks larger than /16 or more than 65 536 addresses in total need scope.allow_large: true."""
    if sc.get("allow_large"):
        return []
    out = []
    total = 0
    for n in nets:
        try:
            net = ipaddress.ip_network(str(n), strict=False)
        except ValueError:
            continue
        total += net.num_addresses
        if net.version == 4 and net.prefixlen < MAX_PREFIX_DEFAULT:
            out.append(f"scope.include: {n} is larger than /{MAX_PREFIX_DEFAULT} – split it, or set scope.allow_large: true")
    limit = int(sc.get("max_addresses") or MAX_ADDRESSES_DEFAULT)
    if total > limit:
        out.append(f"scope.include: {total} addresses in total, limit {limit} – raise scope.max_addresses or set "
                   f"scope.allow_large: true")
    return out
