# Notes for coding agents

nopeday compares public vulnerability lists with what is installed on this computer. For small businesses without a
security team, so every sentence it prints must be understandable without one.

## Layout (`src/nopeday`)

- `net.py` the only network code · `archive.py` OSV lists of all ages · `fresh.py` new CVE records · `record.py` one CVE
- `ubuntu.py`, `debian.py`, `alpine.py` (chosen by `trackers.py`) security data of the distributions
- `machine.py`, `packages.py`, `images.py` what is here: disk, processes, system packages, containers
- `versions.py` order of versions · `judge.py` the verdict on one copy · `scan.py` everything together
- `updates.py` which command updates what · `plan.py` the steps, in order · `fix.py` runs them · `ignore.py` what is left out
- `report.py` output for people · `page.py` the HTML report (no scripts, everything through `e`) · `lang.py` + `languages/*.json` translations · `advise.py` checks AI advice

## Rules

1. Everything but `nopeday fix` is read only, and nothing ever sends an exploit or a probe, not even to localhost.
   `fix.py` is the only module that runs an update: after a yes typed at a terminal for that very command, as a list of
   arguments without a shell, only in the shapes of `fix.KNOWN`, and only for places the user has set up (`fix._yours`). Never
   take the program to start from a folder that was found on the disk. No flag may skip the question, and what was typed
   before it does not count. What changes a project, a website or a container stays a command that is shown. "done" needs a
   second look without new gaps. Try changes with `eval/fix.sh` (`system`, `conda`, `hostile`), in containers.
2. Every request goes through `net.Client` to a listed host. Never put a package name, version or path into one.
3. What could not be checked is `UNKNOWN` or a gap, never `FIXED` or `ABSENT`. A new source or ecosystem needs a test
   for that. A reader that fails raises or adds to `Inventory.unread`; it never returns an empty list instead.
4. Text from public sources, file names and image names are untrusted: print them with `report.say` (one line) or
   `say_text` with a mark, never execute them, and quote them when they go into a command that is shown. A command stands
   alone on its line (`say_fix`); notes follow after a line break.
5. AI output is never executed and always labelled by `advise.review`.
6. Every sentence for people goes through `lang.t` (or `N` when it is only stored) and into all catalogs. A test checks
   that they are complete and that fields and commands are unchanged. `--json` stays English.
7. Tests stay offline (`Fake` in `tests/conftest.py`). `eval/` measures on a real machine; `eval/local` holds private
   paths and is never committed. Numbers in the README come from `eval/` and are dated.
8. The version stands in `pyproject.toml`, `src/nopeday/__init__.py` and `.claude-plugin/plugin.json`; a test compares them.
9. The dates in `scan.ENDS` come from python.org, nodejs.org and php.net. Add new series there.

`.venv/bin/ruff check . && .venv/bin/pytest -q`
