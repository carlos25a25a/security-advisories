# Advisory (researcher draft) — XXE in OfficerBreaker

**Product:** https://github.com/nedlir/OfficerBreaker (Java CLI tool; removes PowerPoint slide protection/metadata)
**Maintainer state:** 598★ · last push 2022-08-02 · effectively end-of-life · no SECURITY.md · PVR not usable
**Class:** XML External Entity injection — **CWE-611**
**Proposed severity:** CVSS 3.1 `CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:H/I:N/A:N` = **5.5 (Medium)** · Priority P4-framed
**Public disclosure:** https://github.com/nedlir/OfficerBreaker/issues/6
**Affected versions:** all releases incl. latest tag `v1.0.0` (2022-07-22) — no fixed version known
**Researcher:** Carlos (github.com/carlos25a25a)

## Summary

OfficerBreaker parses attacker-supplied Office (OOXML/XML) documents using
`javax.xml.parsers.DocumentBuilderFactory` obtained via plain `newInstance()` **without** setting
the standard XInclude/DOCTYPE/entity-processing hardening features and **without** a
`EntityResolver` deny-resolver. The tool's core purpose is disabling Office protections of
files an analyst considers untrusted, therefore hostile-document ingestion is the intended
operating mode — an XXE whose blast radius reaches local file disclosure and internal network
interaction (SSRF) from within the parser (`java.net.URL` connection establishment during entity
resolution).

## Technical detail (verified against live `master`)

- `src/officerbreaker/XMLParser.java:33` — `DocumentBuilderFactory.newInstance()` with no
  `setFeature(...)` hardening calls anywhere in the path.
- `XMLParser.java:35` — `documentBuilder.parse(new FileInputStream(new File(filePath)))`
  invoked on user-selected documents (`XMLFileToDocument` flow).

## Impact

A crafted `.pptx`/XML payload processed by OfficerBreaker can:

1. Read local files (e.g., via `jar:file:`/`file:` SYSTEM entities encoded into parsed output), and
2. Trigger outbound connections to attacker-chosen hosts (blind SSRF / interaction of internal services).

Constrained by UI requirement (operator chooses the file) and output channel — hence Medium/5.5 with
P4-framing rather than High.

## Remediation (3-line-class fix, per issue #6)

```java
DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
// ou, si DOCTYPE requerido: disallow external entities + resolver-blanco:
f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
f.setXIncludeAware(false);
f.setExpandEntityReferences(false);
```

Equivalent hardening applies to the `TransformerFactory` instantiated at `XMLParser.java:51`.

## References

- OWASP XML External Entity Prevention Cheat Sheet
- CWE-611; issue #6 (contains full PoC document description)
