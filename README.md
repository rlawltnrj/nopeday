# nopeday

**Does this CVE concern my machine, and what do I do until the patch is in?**

```console
$ nopeday scan                    # what is new and concerns this machine?
$ nopeday check CVE-2026-140097   # one vulnerability in detail
$ nopeday schedule --install      # scan every day, then: nopeday last
```

The name: a 0-day should be a nope-day.

nopeday looks at Ubuntu packages, the running kernel, and every npm and Python package on the disk. For each affected
copy it says whether it is running, whether it listens on the network, how to fix it, and which workarounds have been
published. It only reads: it never changes, attacks or tests anything, and it needs no root.

## Verdicts

| Verdict | Meaning |
|---|---|
| ACT NOW | an affected version is running |
| RESTART NEEDED | the fix is installed, but a process still runs the old code |
| PRESENT | an affected version is installed, but was not seen running |
| UNKNOWN | something that may matter could not be checked; this is not "safe" |
| FIXED / NOT FOUND | every copy found is fixed / nothing affected in the places searched |

## Privacy

Requests carry a vulnerability ID, a date range, or the name of a public file, never what is installed. The comparison
happens here. `--show-queries` lists every request. Asking for one CVE by ID does show the source that someone is
interested in it; `scan` does the same for an exploited CVE whose product name matches a package you have.

## Where the answers come from

| Source | Used for |
|---|---|
| Canonical's daily security file | every CVE of every Ubuntu package, fixed or not |
| GitHub Advisory Database, OSV | npm and Python packages |
| The CVE project's daily files | CVEs that the package databases do not have yet |
| CISA's list | what is being exploited |

A CVE record names a product, and unrelated products share names. It counts only if the record and the installed package
name the same source repository; if that cannot be compared, the scan lists it as undecided.

## Used with an AI

`skills/nopeday` is a skill for Claude Code. The program judges; the AI reads and explains. When no workaround is
published, the AI may propose one, and `nopeday advise` checks the proposal: a quote must be word for word in a public
source, and a measure needs its side effects, a way back and a way to confirm it. Everything else is labelled
"AI SUGGESTION".

## How well does it work?

Measured on 2026-12-23 on one Ubuntu 24.04 (WSL) machine with about 2,100 distinct npm and Python packages.

| Test | Result |
|---|---|
| 60 npm and Python CVEs not used in development, against a key built from the OSV archives with other code | 59 exact, 0 wrongly called safe, 1 false alarm |
| 60 newly drawn ones after fixing that false alarm | 60 exact |
| 24 random Ubuntu CVEs, against `pro fix --dry-run` | agrees on all 22 that `pro fix` answered |

For 14 very new CVEs that GitHub's reviewed database did not have yet, the version ranges were compared with the
CVE records by hand and all fit. This tests finding and comparing versions. Whether something is running, whether it is reachable, and the quality of AI
advice have no such measurement yet.

## Limits

- Ubuntu only for system packages. No Go, Rust, Java, Ruby or PHP packages yet; they give UNKNOWN.
- Not searched: container images, virtual machines, the Windows side of WSL, code bundled into other files.
- "Running" means a program of the same project runs, not that the vulnerable function is reached.
- Without root, sockets of other users' processes cannot be seen.
