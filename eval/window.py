"""Somebody who uses the window of nopeday: says yes to everything, types the password, reads the end. The page is not drawn; this sends what it sends.

Used by fix.sh in a container, in the place of a browser: PASSWORD LOG [option of a browser ...] --app=ADDRESS
The last line of LOG says how it ended."""

import http.client
import json
import sys
import time

password, log = sys.argv[1], open(sys.argv[2], "w", buffering=1)
origin, _, ticket = next(x for x in sys.argv if x.startswith("--app=")).removeprefix("--app=").partition("/#")
began, key, version, tried, seen, shown = time.monotonic(), ticket, 0, [], [], None


def send(what, **more):
    there = http.client.HTTPConnection(origin.removeprefix("http://"), timeout=60)
    there.request("POST", "/", json.dumps({"what": what, **more}), {"Origin": origin, "Content-Type": "application/json", "X-Nopeday": key})
    raw = there.getresponse().read()
    there.close()
    if password.encode() in raw:
        raise SystemExit("the password came back")
    return json.loads(raw)


def say(text):
    print(f"[{time.monotonic() - began:5.0f}s] {text}", file=log)


def use():
    """One look at the page, and what somebody does then. True: done."""
    global version
    news = send("news", version=version, language="en", log=True)
    version, view = news["version"], news["view"]
    task, asked, question = view["task"], view["login"] or (view["task"] or {}).get("asked"), view["question"]
    if view["looking"]:
        return False
    if asked:
        time.sleep(1)
        if asked["kind"] == "secret":
            say("types the password")
            send("answer", number=asked["number"], text=password)
        elif asked["kind"] != "quiet":  # that one may only be at work
            yes = asked["kind"] == "yes" or asked["calm"] == "yes"
            say(f"{asked['title']} {[b for _, b in asked['lines']]} -> {asked['yes'] if yes else asked['no']}")
            send("answer", number=asked["number"], yes=yes)
    elif task and (task["over"] or task["stuck"]):
        for item in task["items"]:
            say(f"  {item['state']:8}{item['name']}: " + "; ".join(b for _, b in item["outcome"]))
        say(task["title"])
        if any(x["state"] == "bad" for x in task["items"]):
            say("the last lines: " + " | ".join(task["log"][-12:]))
        if task["over"]:
            send("finish")
        else:
            time.sleep(1)
            send("rest", number=task["rest"], yes=True)
    elif task:
        time.sleep(0.5)
    elif question:
        commands = [c for part in question["parts"] for c in part["commands"]]
        if commands in tried or len(tried) == 3:
            say("not a second time: " + " ; ".join(commands))
            return True
        tried.append(commands)
        time.sleep(1)
        say("yes to: " + " ; ".join(commands))
        send("yes", number=question["number"])
    elif view["head"] and view["main"]:
        say(view["head"]["title"] + " " + view["head"]["problem"] + " " + " / ".join(f"{x['title']}: {'; '.join(x['lines'])}" for x in view["know"]))
        if view["main"]["what"] != "start":
            return True
        send("update")
    return False


try:
    key = send("enter")["key"]
    while not use():
        if time.monotonic() - began > 1500:
            raise SystemExit("it took too long")
    print(f"OK, after {len(tried)} times yes", file=log)
except BaseException as exc:
    print(f"FAILED: {type(exc).__name__}: {exc}", file=log)
