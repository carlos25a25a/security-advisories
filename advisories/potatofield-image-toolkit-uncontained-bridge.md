# Advisory (researcher draft) — Uncontained fs/shell bridge in PotatofieldImageToolkit

**Product:** https://github.com/CNOliverZhang/PotatofieldImageToolkit — Electron/Vue image toolbox, 1024★, actively maintained (push 2026-12-23)
**Class:** Insufficient renderer→main bridge containment (filesystem capability exposure; CWE-250-class design + CWE-22-family absent path checks)
**Proposed severity:** CVSS 3.1 `CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H` = **6.3 (Medium)**, amplifier of any renderer-level code execution
**Disclosure:** public issue #103 (maintainer-active, consistent with cohort precedent) https://github.com/CNOliverZhang/PotatofieldImageToolkit/issues/103
**Researcher:** Carlos (github.com/carlos25a25a)

## Summary

The preload bridge (`src/preload/index.ts`) exposes an unrestricted filesystem/shell capability API
to the renderer (`contextBridge`), and every corresponding `ipcMain.handle` in `src/main/ipc.ts`
trusts renderer-supplied absolute paths with no containment root:

- `fs:readFileBase64` → arbitrary file read (exfiltratable to renderer)
- `fs:writeFileBase64` → arbitrary file write
- `fs:remove` → **recursive** `fsp.rm(path,{force:true,recursive:true})` — directory-tree deletion
- `shell:openExternal` → no scheme allowlist (identical signature to biu case)
- `shell:openPath` / `shell:showItemInFolder` → arbitrary launcher invocation

Verified against live HEAD 2026-12-27: `ipc.ts:228-234` handlers, `fs.ts:47-64` implementations,
`preload/index.ts` full-exposure object.

## Difference vs. the biu pattern (honesty note)

Same bridge-layer audit-first heuristic (house doctrine: "the gap lives in the bridge"). Here we did
NOT confirm a remote-HTML sink feeding the renderer in our pass (code search for `v-html`/`innerHTML`
came back empty) — so no end-to-end drive-by chain is claimed. Framing: capability-gap amplifier:
any future renderer compromise (dependency/bundle hijack, compromised remote resource, prototype
pollution) escalates directly to user-privilege arbitrary read/write/recursive-delete.

## Remediation direction

1. Root-containment helper: canonicalize (`path.resolve`) + prefix-check against configured
   workspace/library roots before any fs op (reject symlink escapes via realpath).
2. Restrict `fs:remove` (no `recursive:true` for renderer callers, or subtree-only).
3. Scheme allowlist in `shell:openExternal` (`https:`/`mailto:`).
4. Narrow `contextBridge` surface: expose intent-level APIs, not raw path CRUD.

## References

- Electron security tutorial (IPC validation sections); precedent record: biu advisory (this repo).
