# Security policy – n8watch-web (console, worker and scanner core)

## Reporting a vulnerability

Please **do not open a public issue** – everyone could read it before there is a fix. Report it privately:
**[Report a vulnerability](https://github.com/1sLpN/n8watch-web/security/advisories/new)** (tab **Security → Report a
vulnerability**; needs a GitHub account). Only you and the maintainer see the report, and the fix can be prepared
with you in the same place. Helpful to include:

- version or commit, operating system and how it was installed
- what you did, what happened and what you expected
- the impact as you see it, and a proof of concept – against your own lab only

## Supported versions

Only the latest release (the default branch) gets security fixes.

## In scope

- bypassing the sign-in (Microsoft Entra ID or local accounts with authenticator app), session or CSRF protection
- acting beyond your role (viewer / analyst / operator), e.g. starting scans or changing marks without the right to
- privilege escalation through the root worker, the installers or the systemd units
- credentials or tokens ending up in logs, the audit trail or the SIEM forwarding
- everything listed for the scanner core in [core/SECURITY.md](core/SECURITY.md)

## Out of scope

- Findings that n8watch reports about the networks it scans – those are results, not vulnerabilities of the tool.
- Issues that need root on the scanner or write access to its code or configuration in the first place.
- Vulnerabilities in third-party tools (nmap, NetExec, certipy, RelayInformer, impacket …) – please report them
  upstream; n8watch then updates its pinned versions.
- Set-ups against the documentation (e.g. local mode without sign-in exposed to the network).

## What happens next

n8watch is maintained by one person in their spare time. You will usually get a first answer within 14 days – no
guarantee. A confirmed issue is fixed in a release with a regression test and mentioned in the release notes;
say so if you want to be credited.

## Hardening

What protects the tool and which test proves each measure: [docs/HARDENING.md](docs/HARDENING.md).
