# Advisory (researcher draft) — Renderer-controlled IPC chain in biu

**Product:** https://github.com/wood3n/biu — Electron music client (bilibili ecosystem), 2871★, actively maintained
**Class:** Cross-site scripting inside Electron renderer (CWE-79) escalated via insufficiently guarded IPC bridge (privileged-child process abuse)
**Proposed severity:** CVSS 3.1 `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:L` = **6.5 (Medium)** · Priority P4-framed
**Public disclosure:** https://github.com/wood3n/biu/issues/266
**Affected versions:** through `v1.16.0` (2026-01-20 release inspected) — maintainer-responsive, remediation tracked in issue
**Researcher:** Carlos (github.com/carlos25a25a)

## Summary

Remote bilibili-generated HTML reaching biu's renderer is injected into the DOM via
`dangerouslySetInnerHTML` (5 independent sites) with no global sanitizer configured.Renderer
JS compromise combines with a privileged preload/IPC bridge lacking defense-in-depth:

- `electron/ipc/dialog.ts:30` — `ipcMain.handle(dialog.openExternal)` forwards an arbitrary
  renderer-supplied string to `shell.openExternal(url)` with **no scheme allowlist**, permitting
  `file:///` (and other unsafe schemes) to launch OS handlers.
- `electron/ipc/local-music.ts:79-84` — `ipcMain.handle(localMusic.deleteFile)` performs
  `fsp.unlink(rendererSuppliedPath)` after only an `isFile()` stat check — **no path containment**
  to the managed library, enabling deletion of user-readable files outside app directories.

## Attack chain (coherent, UI-mediated)

Attacker-influenced bilibili content → executed in renderer (XSS) → invokes
`window.electron.dialog.openExternal("file:///C:/…/x.exe")` (Windows shell-handler behavior)
and/or deletes files through `localMusic.deleteFile("…arbitrary path…")`.

Impact is mitigated by user navigation/interaction requirements, which we weight in the P4-framed
severity (6.5). Systemic note: the audit-first heuristic for this cohort is that
**the gap lives in the bridge layer** (`preload`/`ipcMain` guards), not in business screens —
match-verified against peer Electron applications in the same cohort.

## Remediation direction (delivered in issue #266)

1. Single sanitizer policy for all remote HTML (`DOMPurify` default posture + per-node allowlist).
2. Scheme allowlist (`https:` etc.) inside the `openExternal` handler; reject `file:`, `javascript:`.
3. Containment check inside `deleteFile`: canonical-path prefix validation against the configured
   music-library roots before `unlink`.
4. Long-term: `contextBridge` minimum-surface API and renderer capability zoning.

## References

- Electron Security Guidelines (shell / IPC sections)
- issue #266; source paths cited above verified 2026-12-28/29 against `master`
