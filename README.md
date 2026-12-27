# security-advisories — carlos25a25a

Independent OSS security research advisories in GitHub-Security-Advisory (GHSA) format.

**Researcher:** Carlos — [github.com/carlos25a25a](https://github.com/carlos25a25a)

## Index

| # | Product | Class | CWE | Severity (proposed) | Disclosure |
|---|---------|-------|-----|---------------------|------------|
| 1 | [nedlir/OfficerBreaker](https://github.com/nedlir/OfficerBreaker) (Java, 598★, EOL ~2022) — **official: [GHSA-58vr-fx9p-pmrg](https://github.com/carlos25a25a/security-advisories/security/advisories/GHSA-58vr-fx9p-pmrg)** | XXE via un-hardened JAXP parsing of hostile OOXML documents | CWE-611 | CVSS 3.1 **5.5** (Medium, P4-framed) | [Public issue #6](https://github.com/nedlir/OfficerBreaker/issues/6) |
| 3 | [CNOliverZhang/PotatofieldImageToolkit](https://github.com/CNOliverZhang/PotatofieldImageToolkit) (Electron/Vue, 1024★, active) — official advisory pending maintainer gesture (issue #103 open) | Uncontained fs/shell bridge (arbitrary read/write/recursive-delete + openExternal no-allowlist) | CWE-250-design/22-family | CVSS 3.1 **6.3** (amplifier framing) | Public issue #103 |
| 4 | [`py-ecoledirecte`](https://pypi.org/project/py-ecoledirecte/) on PyPI (Python, vendor-unreachable, uploaded 2026-12-27) | All-requests `verify=False` incl. **login** + blanket InsecureRequestWarning suppression + plaintext session cache (password/cookies/2FA/x_token) in site-packages | CWE-295 + CWE-312 | CVSS 3.1 **6.0** (Medium) | **CONTACTED: [upstream issue #1](https://github.com/m1k4b/python-ecoledirecte-api/issues/1)** (channel found post-record; upstream patched session location but keeps verify=False) |
| 2 | [wood3n/biu](https://github.com/wood3n/biu) (Electron, 2871★) — **official: [GHSA-w3hq-qh85-mgq7](https://github.com/carlos25a25a/security-advisories/security/advisories/GHSA-w3hq-qh85-mgq7)** | Renderer-controlled IPC: unsanitized bilibili HTML → XSS → `shell.openExternal` without scheme allowlist + arbitrary `unlink` without path containment | CWE-79 + CWE-250-class IPC design | CVSS 3.1 **6.5** (Medium, P4-framed) | [Public issue #266](https://github.com/wood3n/biu/issues/266) |

## Methodology (summary)

Passive/clone-based source analysis; every claim verified against live default branches (×2),
respecting responsible disclosure. Dead/EOL projects with disabled Private Vulnerability Reporting
were disclosed via public issues (standard practice for unmaintained repositories). Active projects
receive PRIVATE-FIRST coordinated disclosure (see companion repos/communications).

- 2 additional in-progress coordinated disclosures handled privately under embargo.
- Framework-positive benchmarks maintained separately (defense-reinforcing case studies).

## Status of these records

These are **researcher-authored draft advisory records** published for transparency and
portability. Official GHSA registry entries are tracked separately via GitHub review flow /
maintainer adoption as applicable.
