# Changelog

## Unreleased

- `scan` finds npm packages with capitals in their name when a CVE record writes the address in lower case.

## 0.1.0 (2026-12-23)

First release.

- `scan`: every known vulnerability that concerns this computer, the urgent ones first, with the command that fixes it.
- `check`: one CVE or GHSA in detail, with published workarounds.
- System packages of Ubuntu, Debian and Alpine; npm, Python, Composer, Java and Ruby packages; WordPress; Python, Node.js
  and PHP themselves; container images; the running kernel.
- `advise` and a Claude Code skill for the time until a patch is in.
- Output in English, Korean, Japanese, Chinese, Spanish, French, German and Portuguese.
