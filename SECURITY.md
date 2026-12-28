# Security Policy

Please report security issues in nopeday privately through
[GitHub private vulnerability reporting](https://github.com/rlawltnrj/nopeday/security/advisories/new), not in a public
issue. You will get an answer within 7 days.

Of particular interest:

- a request that reveals what is installed on the computer
- a command that is printed and does something else than it says, for example because of a crafted file or image name
- the window, the terminal or `nopeday fix` running something without a yes, or something else than it showed
- another web page, another user of the computer or a program that tries ports getting into the window, see below
- a server that is looked at with `--server` and gets anything to run on this computer, or learns something about it; or anything that is
  changed or left behind on the server
- a script or a link of somebody else in the HTML report
- text from a public source or an AI that is executed, or shown without its label
- a result that says "fixed" or "not found" although the check failed

## The window

Updates can be started in the window and a password goes through it. It is a page that nopeday serves on 127.0.0.1, at a random port, as
long as it is open.

- Every connection has to belong to a program of the same user; the system knows whose it is. Others are closed before anything is read. (Inside
  WSL, what comes from Windows cannot be told apart by user.)
- The browser is started with a ticket that is good once. If it comes twice, nopeday ends. For the ticket the page gets a key, which goes with
  every request.
- Every request has to name exactly this address as its host and its origin, and has to be JSON with a header of its own. Other pages cannot do that.
- The page cannot say what runs. nopeday keeps the commands of a question, and the page only gives the number of that question. An answer
  that comes earlier than 0.6 seconds after the question, or to an older one, is ignored. No two questions have the same number.
- Nothing is loaded from elsewhere, the page has no inline scripts, and what comes from outside is only put in as text.
- It opens in a browser profile of its own, so extensions do not read along and no password is offered for saving.
- It is not opened as root or over ssh.

What it does not protect against: programs that already run as the same user. They can do everything that this user can, also without nopeday.

A vulnerability that nopeday missed or reported wrongly is an ordinary bug: please open an issue. Leave out names and
paths you do not want to be public.
