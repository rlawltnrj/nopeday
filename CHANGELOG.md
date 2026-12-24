# Changelog

## 0.3.1 (2026-12-24)

Fixes from an independent review of 0.3.0. Please update.

- The window: another user of the same computer could get past the check of whose connection it is (by calling from 127.0.0.2, or in the way of
  IPv6) and, being faster than the browser with the ticket, get into the window. Now every connection has to belong to the same user, or it is
  closed before a word of it is read. Connections of others also take no threads any more. Only computers with several users were concerned.
- Closing the terminal in which nopeday was started, or ending nopeday, could cut off an update in the middle. Now the window goes on without
  that terminal, and an update that runs is always seen to its end. Ctrl-C twice still stops it, after a warning.
- An answer, also a password, that arrives late is no answer to the question of another program.
- "Go on with the rest" after an update that failed is only good for this one: a double click could also have said it for the next that fails.
- A program that asks something nopeday does not recognise can be answered now: after a minute without a word there is a field for it. Before, such an
  update waited forever, also after the window was closed.
- A damaged or outdated answer of OSV for one vulnerability removed what was known about it until its next change. Now what was known stays, it
  is said, and it is fetched again next time. The first scan with this version downloads the lists once more (up to 350 MB), so that nothing is missing.
- nvm: with a default like `24.1`, new terminals could change to the new Node.js before the programs of `npm install -g` were there.
- A vulnerability with several numbers is found by each of them, also in "Good to know".

## 0.3.0 (2026-12-23)

A window for everybody, and your servers.

- `nopeday` and `nopeday fix` at a terminal open a window: what is wrong, why it matters, and a button that updates. "More details" shows
  IDs, versions, paths, commands and the whole output. Bright, dark or like the computer. It needs Chrome, Edge, Chromium, Brave or Vivaldi, inside
  WSL those of Windows, and only this window can use it (see SECURITY.md).
- `nopeday tui` is the same inside the terminal, for the mouse or the arrow keys. `nopeday` goes there by itself where no window can open.
  What is printed as before: `nopeday cli` or `nopeday scan`, and `nopeday cli fix`. Without a terminal nothing changes.
- "Update all" shows every command and asks once; it stops and asks if one does not end well, and looks again at the end. Single updates can be
  left out. As text, every update is still asked for by itself.
- What is new since yesterday is marked, the holes are drawn as a bar, and a program or a CVE number can be found.
- `nopeday history` shows what was updated with nopeday. It is kept on this computer only.
- nopeday says when there is a newer version of itself, and `nopeday self-update` installs it after a yes. For that it asks GitHub once a day.
- The report, looking every day, the language and the servers can be chosen without typing a command.
- The lists are brought up to date whenever they are older than an hour. Before, OSV's were up to three days old, so a malicious package from
  today was only known later. Only what has changed is fetched: a few MB instead of 350 every three days. The first scan with this version downloads
  everything once more.
- `--server` looks at a server over ssh: only reading, nothing is installed there, and the comparing is done here. `nopeday server`
  keeps the list for the window.
- `nopeday fix` says "done" only if nothing is left there, also nothing undecided, and an update is not called finished if a list of packages could
  not be downloaded.
- Images are not read if the copy that Docker makes of them could fill the disk.
- A folder whose name looks like an option (`--registry=...`) does not get into a command.
- `nopeday fix` checks a Python or conda environment before and after an update: packages that do not fit together any more, that are
  missing, or that are there in two versions, and names the command that puts back what is missing.
- Updates that only Ubuntu Pro gets are not promised to those without it, and are not at the top of the list for them.
- Fixed: `nopeday fix` said "done" about an update that had ended with an error.
- Fixed: after the update of a Node.js from nvm, new terminals could find no Node.js at all (nvm looks up again what its default `lts/*` is, and
  that can be a version that is not there), and programs of `npm install -g` stayed behind. Now these programs come along, and new terminals
  change to the new version only after a second look has found all of them there. If 0.2.0 did this to you: `nvm alias default 24`, and in a
  new terminal `nvm reinstall-packages` with the old version.
- The report for the browser names fonts for Korean, Japanese and Chinese.
- New dependency: `textual`. Without it, or in a terminal that cannot show a screen, everything is printed.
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
