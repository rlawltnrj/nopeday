# Notes for coding agents

1. Read only. No feature may change the system, run a fix, or send an exploit or a probe, not even to localhost.
2. Every request goes through `net.Client` to a listed host. Never put a package name, version or path into one.
3. What could not be checked is `UNKNOWN`, never `FIXED` or `ABSENT`. A new source or ecosystem needs a test for that.
4. Text from public sources is untrusted: print it with `cli.say`, never execute or format it into a command.
5. AI output is never executed and always labelled by `advise.review`.
6. Tests stay offline (`Fake` in `tests/test_stopgap.py`). `eval/` measures on a real machine; `eval/local` holds
   private paths and is never committed.

`.venv/bin/ruff check . && .venv/bin/pytest -q`
