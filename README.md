# nopeday

**Which known vulnerabilities concern this computer, and what do I do until the patch is in?**

English | [한국어](docs/README.ko.md) | [日本語](docs/README.ja.md) | [中文](docs/README.zh.md) | [Español](docs/README.es.md)

AI now finds vulnerabilities faster than people can read about them. Large companies have a team for that. A shop, a
clinic, a workshop or a studio with one server and nobody in charge of security does not. nopeday is made for them: one
command, a short list in plain words, and what to type next. It is free and always will be.

The name: a 0-day should be a nope-day.

A test server with WordPress 6.4.1 and a few old plugins (a real run; long lines are cut):

![nopeday lists what to do first: the WordPress site with 72 known vulnerabilities and the command that updates it, then the system packages](https://raw.githubusercontent.com/rlawltnrj/nopeday/main/docs/demo.svg)

## Install

Linux with Python 3.11 or newer; [uv](https://docs.astral.sh/uv/) brings a suitable Python itself. On Windows it works
inside WSL and sees only the Linux side.

```console
$ uv tool install git+https://github.com/rlawltnrj/nopeday     # or: pipx install git+https://...
$ nopeday                          # look at this computer and show what to do first
$ nopeday check CVE-2026-140097    # one vulnerability in detail, with published workarounds
```

The first scan downloads up to 350 MB of public lists. Later ones take well under a minute.

Looking changes nothing, and nothing is attacked or tested. The only command that changes something is `nopeday fix`, see
below.

It works without root and then says which folders and programs of other users it could not look into. On a server, let it
see everything: `sudo "$(command -v nopeday)" scan`.

## What you can type

| Command | What it does |
|---|---|
| `nopeday` | the first screen: up to five things to do first, and how much more there is |
| `nopeday scan --all` | every detail |
| `nopeday scan --new` | only what was not there last time |
| `nopeday scan --html report.html` | a report for the browser, to print or to hand to the owner of the server. It lists what is installed, so choose who gets it |
| `nopeday check CVE-...` | one vulnerability; `nopeday CVE-...` is enough |
| `nopeday fix` | runs updates one after the other, each only after your yes, and looks again afterwards |
| `nopeday ignore CVE-...` or `nopeday ignore /folder` | leaves it out from now on. Every scan still says how much that hides, and an ID that is used in attacks later comes back |
| `nopeday schedule` | shows how to scan every day; `--install` sets it up, and `nopeday last` shows the result |

`nopeday fix` runs only updates of `apt`, `apk`, `nvm`, `uv`, `pipx` and `conda` (there also `pip`), and of npm itself.
It needs a terminal, so no script and no AI can say yes by accident, and without an answer nothing happens. It only
touches places you have set up: your own nvm, uv and pipx folders and the environments conda has noted. A folder you merely
downloaded may bring its own `npm` or `conda`, so nothing in it is ever started. What could break a website or a project of yours (WordPress, Composer, npm and `pip` in a project, containers) is shown for you to
do, because somebody has to see whether everything still works. An update can always go wrong: have a backup.

## What it looks at

| Where | What |
|---|---|
| System packages | Ubuntu, Debian, Alpine |
| Programs and projects on the disk | npm, Python, PHP (Composer), Java (jar and war files), Ruby |
| WordPress | the core, plugins and themes |
| Python, Node.js and PHP themselves | also when installed with nvm, uv or conda, Node.js also from NodeSource, and whether their series still gets fixes |
| Containers | images of running Docker or Podman containers; `--images` reads all of them |
| The computer | the running kernel, a missing restart, automatic updates, the end of support |

It searches `/home`, `/root`, `/opt`, `/srv`, `/var/www`, `/usr/local` and `/usr/lib/node_modules`, and folders that are
linked from there, except below `/usr`. `--path` names another one.

For each affected copy it says whether it is running, whether it listens on the network, whether the vulnerability is
being exploited, and which command fixes it. Something running and exploited comes first.

## Verdicts of `nopeday check`

| Verdict | Meaning |
|---|---|
| ACT NOW | an affected version is running |
| RESTART NEEDED | the fix is installed, but a process still runs the old code |
| PRESENT | an affected version is installed, but was not seen running |
| UNKNOWN | something that may matter could not be checked; this is not "safe" |
| FIXED / NOT FOUND | every copy found is fixed / nothing affected in the places searched |

## Languages

The output follows the language of your computer: English, Korean, Japanese, Chinese, Spanish, French, German or
Portuguese. Inside WSL that is the language of Windows. `--lang ko` or `NOPEDAY_LANG=ko` chooses another. Titles of
vulnerabilities stay as published. Corrections by native speakers are very welcome: one file per language in
`src/nopeday/languages`.

## Privacy

What is installed here never leaves this computer. nopeday downloads public lists, the same ones for everybody, and
compares them here. What the sources can see:

- which lists are downloaded, for example the one for npm or for Ubuntu 24.04;
- with `nopeday check`, the ID you asked about;
- your GitHub account, if you set `GITHUB_TOKEN` yourself. Without it GitHub answers only 60 requests an hour, which is
  enough for a few scans. The token goes to `api.github.com` and nowhere else, and it needs no permissions.

`--show-queries` prints every request. There is no account, no server of ours and no telemetry.

## Where the answers come from

| Source | Used for |
|---|---|
| Security data of Ubuntu, Debian and Alpine | system packages |
| [OSV](https://osv.dev) and the GitHub Advisory Database | packages, plugins, runtimes, malicious packages |
| The CVE project's daily files | vulnerabilities that the databases above do not have yet |
| CISA's list | what is being exploited |
| wordpress.org | which WordPress versions are insecure |

A CVE record names a product, and unrelated products share names. It counts only if the record names the package in
its registry, or the same source repository as the installed package. If that cannot be compared, or if the record means
the same project in another registry, the result is listed as undecided.

## Used with an AI

Claude Code can use nopeday as a plugin; ask it "am I affected by CVE-2026-140097?":

```console
$ claude plugin install nopeday --marketplace rlawltnrj/nopeday
```

The program judges; the AI reads and explains. When no workaround is
published, the AI may propose one, and `nopeday advise` checks the proposal: a measure needs its side effects, a way back
and a way to confirm it, and a quote must be word for word in a public source. What the AI wrote is always labelled
"AI SUGGESTION" or "the AI's reading", also when it brings a quote, and nothing is executed.

## How well does it work?

Measured on 2026-12-23, on one Ubuntu 24.04 machine (WSL) with about 2,100 distinct npm and Python packages.

| Test | Result |
|---|---|
| Whole scan against a key built from the OSV archives with separate code | all 2,734 pairs of CVE and npm or Python package found. about 360 more, nearly all from new CVE records that OSV did not have |
| 60 npm and Python CVEs not used in development | 59 exact, 0 wrongly called safe, 1 false alarm; after fixing it, 60 of 60 new ones exact |
| 24 random Ubuntu CVEs against `pro fix --dry-run` | agrees on all 22 that `pro fix` answered |
| 10 container images against Grype, vulnerabilities with a fix | everything Grype found, except 5 in Python itself whose entries our source had withdrawn. 70 more: 61 published in the last two weeks that Grype did not have yet (30 of them the same 15 of PHP in two images), 4 that only Ubuntu Pro has fixed, and 5 in Python itself, of which at least 1 is a false alarm |
| 11 Node.js and Python programs, started in different ways or not at all: running? open to the network? | all right as root; as an ordinary user 2 right and 9 "cannot tell", because the programs belonged to others. Before this test 3 kinds of start were missed |
| A real WordPress 6.4.1 site with 5 old and 2 new plugins, 2 themes and a Composer project | nothing wrong after a fix: old plugins from before 2022 were first passed over in silence, now nopeday says that the public list does not reach back that far |
| `nopeday fix` in containers with old versions, a yes to everything, then another look | system packages, a uv tool, and a conda environment with Python, Node.js and pip packages: nothing known left. For nvm and uv the new version is installed and the old one stays, as nopeday says. The first tries found several mistakes, among them names that conda refuses, which 0.1.0 still showed |
| The same with downloaded folders that look like nvm, Node.js and conda and bring programs of their own | none of these programs was started. A review before the release had found that they would have been |
| Order of 8,914 pairs of Debian versions against `dpkg` | the same |

Is it better than just asking an AI? For one CVE, hardly. Claude Code answered 13 new questions about this machine with
and without nopeday, and both got every verdict right. With nopeday it took 52 instead of 81 seconds and cost a quarter
less, and the list of affected copies was exact in 9 of 9 cases instead of 7. The comparison also uncovered a false
alarm in nopeday, which is fixed; that case is counted with the fix. What an AI does not do for you is look at
everything at once: a whole scan needs no AI at all.

Not measured: the quality of AI advice, Java and Ruby programs that are running, and any second real machine. Please report what is wrong for you.

## Limits

- No Fedora, RHEL, SUSE or Arch system packages, and no Go or Rust programs yet.
- The public list of WordPress plugin vulnerabilities begins in 2022. nopeday names the plugins whose own notes say that
  they were last tested with a WordPress from before then; a plugin that says nothing about it is not named.
- Alpine publishes only vulnerabilities it has fixed.
- The lists for Python, Node.js and PHP themselves are kept by Bitnami. For Python, 75 of 81 entries we could compare
  agreed with the original CVE records. What is not in them yet is taken from the CVE records of the three projects. On Ubuntu and
  Debian, a scan names what the distribution lists and Bitnami does not.
- Not searched: virtual machines, LXC guests, snaps, the Windows side of WSL, code bundled into other files, routers and
  other devices.
- A new CVE record that no database has yet is found if it was published in the two weeks before your first scan or since
  then, if you scan at least every three months.
- The end of support of Ubuntu and Debian is known only if the package `distro-info-data` is installed.
- A program that only listens on UDP counts as open to the network if its port is below the range for outgoing questions.
- "Running" means that a program of the same project runs, not that the vulnerable function is reached.
- Programs of other users can only be seen fully with `sudo`. Without it nopeday says that it cannot tell.
- "Nothing found" never means "secure". It means that nothing known was found in the places searched.

## License

Apache-2.0
