# Changelog

## Unreleased

- `nopeday --lang ko --help` shows the overview, like `nopeday --help`, instead of the help of `scan`.

## 0.2.0 (2026-12-23)

Easier to use.

- `nopeday` alone looks at the computer and shows up to five things to do first; `nopeday scan --all` shows every detail,
  as `nopeday scan` did before.
- `nopeday fix` runs updates of apt, apk, nvm, uv, pipx and conda one after the other, each only after a yes at a terminal
  and only in places you have set up, and looks again afterwards.
- `nopeday ignore` leaves a CVE or a folder out. Every scan says how much that hides.
- `nopeday scan --html report.html` writes a report for the browser.
- Help and error messages in all eight languages, a hint after a typing mistake, and `nopeday CVE-...` without `check`.
- Shows what it is doing while you wait.
- Fixed: commands for conda used names that conda does not know, and tried to update what pip had installed.
- Fixed: a conda environment with both Python and Node.js only got the command for one of them.
- Fixed: the command for Python and Node.js in a conda environment stays within their series, instead of going to the newest.
- Fixed: system packages updated only hours ago were said to be "not built by" the distribution; its data did not know them yet.
- Fixed: downloads in the store of newer versions of mamba were taken for installed packages.
- `scan --json`: new `todo` and `left_out_by_user`.
- `scan` finds npm packages with capitals in their name when a CVE record writes the address in lower case.

## 0.1.0 (2026-12-23)

First release.

- `scan`: every known vulnerability that concerns this computer, the urgent ones first, with the command that fixes it.
- `check`: one CVE or GHSA in detail, with published workarounds.
- System packages of Ubuntu, Debian and Alpine; npm, Python, Composer, Java and Ruby packages; WordPress; Python, Node.js
  and PHP themselves; container images; the running kernel.
- `advise` and a Claude Code skill for the time until a patch is in.
- Output in English, Korean, Japanese, Chinese, Spanish, French, German and Portuguese.
