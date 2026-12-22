#!/bin/sh
# Does nopeday see what runs and what listens? Starts servers whose answer is known, inside a throwaway container:
#   docker run --rm --cap-add SYS_PTRACE -v "$PWD":/src:ro -v "$(command -v uv)":/usr/local/bin/uv:ro node:22-bookworm sh /src/eval/usage.sh
[ -f /.dockerenv ] && [ -d /src ] || { echo "run this inside a throwaway container, as shown above" >&2; exit 2; }
[ -n "$DEBUG" ] || exec 2>/dev/null
cp -r /src /tmp/s && cd /tmp/s && uv venv -q -p 3.13 /tmp/v && uv pip install -q --python /tmp/v/bin/python /tmp/s
useradd -m web
app() { # name, address or "-", how it is started
    mkdir -p "/srv/$1" && cd "/srv/$1" && npm init -y >/dev/null && npm install --silent --no-audit minimist@1.2.5 express@4.17.1 >/dev/null
    printf 'require("minimist"); require("express")().listen(%s, "%s")' "$3" "$2" > server.js
}
app node-open 0.0.0.0 8001; app node-local 127.0.0.1 8002; app node-idle - 0; app node-other-user 0.0.0.0 8003; app node-cluster :: 8004
printf 'const c=require("cluster"); if(c.isPrimary){c.fork();c.fork()} else {require("express")().listen(8004,"::")}' > /srv/node-cluster/server.js
(cd /srv/node-open && node server.js &) ; (cd / && node /srv/node-local/server.js &)
(cd /srv/node-other-user && setpriv --reuid web --regid web --clear-groups node server.js &) ; (cd /srv/node-cluster && node server.js &)
app node-parent 0.0.0.0 8005; (cd /srv && node node-parent/server.js &)
for n in py-open py-local py-idle py-active py-other-user; do
    uv venv -q -p 3.13 "/srv/$n/.venv" && uv pip install -q --python "/srv/$n/.venv/bin/python" flask==2.2.2 werkzeug==2.2.2 waitress==2.1.2
    printf 'import flask\napp = flask.Flask("a")\n' > "/srv/$n/app.py"
done
chmod -R a+rX /srv /root
(cd /srv/py-open && .venv/bin/waitress-serve --listen=0.0.0.0:8011 app:app >/dev/null 2>&1 &)
(cd /srv/py-local && .venv/bin/python -m flask run --port 8012 >/dev/null 2>&1 &)
(. /srv/py-active/.venv/bin/activate && cd /srv/py-active && python -m flask run --port 8013 --host 0.0.0.0 >/dev/null 2>&1 &)
(cd /srv/py-other-user && setpriv --reuid web --regid web --clear-groups .venv/bin/python -m flask run --port 8014 --host 0.0.0.0 >/dev/null 2>&1 &)
sleep 4
for p in 8001 8002 8003 8004 8005 8011 8012 8013 8014; do node -e "fetch('http://127.0.0.1:$p/').catch(() => console.log('$p did not start'))"; done
expect() { cat <<'T'
node-open running open
node-local running local
node-idle idle -
node-other-user running open
node-cluster running open
node-parent running open
py-open running open
py-local running local
py-idle idle -
py-active running open
py-other-user running open
T
}
cat > /tmp/look.py <<'P'
import json, sys
hits = json.load(open(sys.argv[1]))["hits"]
right = unsure = 0
rows = [line.split() for line in sys.stdin]
for name, state, net in rows:
    mine = [h["finding"] for h in hits if h["finding"]["where"].startswith(f"/srv/{name}/")]
    got = {("running" if f["running"] else "idle" if f["running"] is False else "?", {True: "open", False: "local", None: "-"}[f["network"]]) for f in mine}
    ok = got == {(state, net)} or state == "idle" and {g[0] for g in got} == {"idle"}
    open_ = not ok and all(g[0] in ("?", state) and g[1] in ("-", net) for g in got) and bool(got)
    right, unsure = right + ok, unsure + open_
    print("ok   " if ok else "cannot tell" if open_ else "WRONG", name, "expected", state, net, "got", sorted(got))
print(f"{sys.argv[2]}: {right} of {len(rows)} right, {unsure} said to be unclear, {len(rows) - right - unsure} wrong")
P
/tmp/v/bin/nopeday scan --json --path /srv > /tmp/root.json; expect | /tmp/v/bin/python /tmp/look.py /tmp/root.json "as root"
chmod -R a+rX /srv /tmp/v /root; mkdir -p /home/web/.cache; cp -r /root/.cache/nopeday /home/web/.cache/; chown -R web /home/web
setpriv --reuid web --regid web --clear-groups env HOME=/home/web /tmp/v/bin/nopeday scan --json --path /srv > /tmp/web.json; expect | /tmp/v/bin/python /tmp/look.py /tmp/web.json "as an ordinary user"
