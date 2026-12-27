# py-ecoledirecte: TLS verification globally disabled + plaintext session cache in site-packages

**Product:** `py-ecoledirecte` on PyPI, version 1.8.6 (uploaded 2026-12-27)
**Language:** Python · **Status:** CONTACTED — upstream identified post-record: m1k4b/python-ecoledirecte-api (linked from its README); bilingual issue filed 2026-12-27 with full record link. Note: repo HEAD already improved session location (~user home, not site-packages) but retains verify=False incl. login/2FA.

**UPDATE 2026-12-27T18:46Z — re-audit of py-ecoledirecte 1.8.9 (released post-contact):** findings UNCHANGED. `verify=False` persists at all 7 transport calls incl. login.awp/doubleauth.awp (`main.py:200,227,231,248,262,269,294`), global `urllib3.disable_warnings` (`:18`), and `_save_session` still dumps plaintext `SAVE_VALUES`+student_data to `<LIB_DIRECTORY>/<username>.session` indent-4 (`:184-192`, i.e. site-packages path). Upstream repo active same day (README-EN commit) — engagement window open.
**Proposed severity:** Medium-High · CVSS 3.1 `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N` ≈ **6.0**

## Summary

The unofficial EcoleDirecte API client (school-portal credentials of French students, many minors) disables TLS certificate verification on **all** HTTPS traffic **including the login endpoint**, globally silences the corresponding warning, and — when the opt-in `cache_session` convenience is enabled — writes the plaintext **password, x_token, cookies and 2FA data to a file inside the Python `site-packages` library directory**, which is typically world-readable and shared across users of the machine.

## Evidence (version 1.8.6, sdist `6d26c23f94bdda22…`)

| # | Location | Issue |
|---|----------|-------|
| 1 | `py_ecoledirecte/main.py:18` | `urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)` — module import time, no opt-out |
| 2 | `main.py:217` | login call: `requests.get("https://api.ecole directe.com/v3/login.awp...", verify=False, ...)` — credentials transit with TLS pinning disabled |
| 3 | `main.py:190` | all subsequent authenticated GETs: `verify=False` |
| 4 | `main.py:174-182, 129-141` | `_save_session()` dumps `SAVE_VALUES` = `[..., cookies, username, password, x_token, _2fa]` as JSON to `{LIB_DIRECTORY}/{username}.session` (import-time constant → site-packages), not a user-private config dir |
| 5 | `main.py:49` | interactive 2FA setup also writes `2fa_config.txt` to the process CWD |

## Impact

* Network attacker on path (hostile Wi-Fi typical of schools) can harvest **ÉcoleDirecte credentials and bearer tokens at login** — the account aggregates grades, absence, medical/conduct notes, cafeteria payments, and family contact data of minors.
* Multi-user machines (cyber-café, school lab, family computer) expose cached plaintext sessions to any local user via the shared library directory.

## Recommended remediation

1. Remove `verify=False`; use the default chain validation (optionally a `--insecure` developer flag with loud CLI warning).
2. Delete the blanket `urllib3.disable_warnings(...)`; warn once per session, honoring user choice.
3. Store session caches under `platformdirs.user_data_dir` / `~/.config` with `0600` perms, not `LIB_DIRECTORY`.
4. Rotate tokens after any network transition; consider keyring integration.

## Method & honesty notes

Static metadata-grade audit (Frugality v6.3): sdist downloaded from PyPI CDN, no live traffic against ecoledirecte.com, no credential collection, no replica-instance probing. Upstream contact attempted through all channels present in package metadata (author, maintainer, homepage, project URLs — all absent); this record stands as the notification of first resort.
