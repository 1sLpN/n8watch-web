# Security policy – n8watch (scanner core)

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately in the n8watch-web repository, which contains this scanner:
**[Report a vulnerability](https://github.com/1sLpN/n8watch-web/security/advisories/new)**. Helpful to include:

- version or commit, operating system and how it was installed
- what you did, what happened and what you expected
- the impact as you see it, and a proof of concept – against your own lab only

## Supported versions

Only the latest release (the default branch) gets security fixes.

## In scope

- n8watch doing more than read-only checks: exploitation, brute force, coercion, sending traffic outside the configured
  scope, or logging on to hosts it should not touch
- credentials ending up in logs, raw output, `result.json`, reports or the SIEM forwarding
- code execution or privilege escalation through tool output, configuration, the installer or the systemd units
- integrity of releases (checksums, SBOM, pinned tools)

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
