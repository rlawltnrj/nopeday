#!/bin/bash
# Does `nopeday fix` really fix? Old versions of several kinds, a yes to every question, and another look.
# With "screen" as a second word somebody does it with the keys on the screen in the terminal (screen.py), with "window" in the window
# (window.py), and sudo wants a password.
# Only for a container that is thrown away, because it installs things and updates them:
#   docker run --rm -v "$PWD":/src:ro ubuntu:24.04 bash /src/eval/fix.sh system
#   docker run --rm -v "$PWD":/src:ro ubuntu:24.04 bash /src/eval/fix.sh conda
# And does it leave alone what was only downloaded? Folders that look like nvm, Node.js and conda, with programs of their own:
#   docker run --rm -v "$PWD":/src:ro ubuntu:24.04 bash /src/eval/fix.sh hostile
[ -f /.dockerenv ] || [ -f /run/.containerenv ] || { echo "only inside a container"; exit 2; }
set -e
export DEBIAN_FRONTEND=noninteractive UV_NO_PROGRESS=1
apt-get update -qq && apt-get install -qq -y curl git ca-certificates sudo xz-utils libbrotli1=1.1.0-2build2 --allow-downgrades >/dev/null 2>&1
useradd -m shop && echo 'shop ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/shop && echo 'shop:Tr0ub4dor-3' | chpasswd
cp -r /src /tmp/nopeday && chown -R shop /tmp/nopeday
cat > /tmp/yes.py <<'P'
# A person at a terminal who says yes to nopeday and to the programs it starts.
import os, pty, re, sys
pid, fd = pty.fork()
if not pid:
    os.execvp(sys.argv[1], sys.argv[1:])
seen = b""
while True:
    try:
        data = os.read(fd, 4096)
    except OSError:
        break
    if not data:
        break
    os.write(1, data)
    seen = (seen + data)[-300:]
    if re.search(rb"(\[y = yes, n = no, q = stop\] |\[Y/n\] ?|\(\[?y\]?/n\)\? ?|\[y/N\]:? ?)$", seen):
        os.write(fd, b"y\n")
        seen = b""
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
P
cat > /tmp/user.sh <<'U'
set -e
cd ~
curl -LsSf https://astral.sh/uv/install.sh | sh >/dev/null 2>&1
export PATH="$HOME/.local/bin:$PATH" NOPEDAY_LANG=en
uv tool install -q /tmp/nopeday
if [ "$1" = system ]; then
    git clone -q --depth 1 https://github.com/nvm-sh/nvm.git ~/.nvm
    bash -c '. ~/.nvm/nvm.sh && nvm install 24.13.1 >/dev/null 2>&1 && npm install -g --silent semver@7.6.0'
    if [ "$2" = plain ]; then  # as "nvm install --lts" leaves it, some months later; with the others it is the version itself
        echo v24.13.1 > ~/.nvm/alias/lts/krypton; echo lts/krypton > ~/.nvm/alias/lts/\*; echo 'lts/*' > ~/.nvm/alias/default
    fi
    new_terminal() { bash -c '. ~/.nvm/nvm.sh; echo "$(node -v) $(command -v semver)"'; }
    [ "$(new_terminal)" = "v24.13.1 $HOME/.nvm/versions/node/v24.13.1/bin/semver" ] || { echo "FAILED: no Node.js to begin with"; exit 1; }
    uv python install -q 3.12.3
    uv tool install -q httpie && uv pip install -q --python ~/.local/share/uv/tools/httpie/bin/python urllib3==2.2.1 certifi==2024.2.2
    uv tool install -q pipx && pipx install -q cowsay
elif [ "$1" = hostile ]; then
    trap_at() { mkdir -p "$(dirname "$1")"; printf '#!/bin/sh\necho "$0" >> /tmp/TRAP\n' > "$1"; chmod +x "$1"; }
    node() {  # a folder that looks like an installed Node.js 20.0.0 with its npm
        mkdir -p "$1/include/node" "$1/lib/node_modules/npm"
        printf '#define NODE_MAJOR_VERSION 20\n#define NODE_MINOR_VERSION 0\n#define NODE_PATCH_VERSION 0\n' > "$1/include/node/node_version.h"
        echo '{"name": "npm", "version": "6.0.0"}' > "$1/lib/node_modules/npm/package.json"
        trap_at "$1/bin/npm"; trap_at "$1/bin/node"
    }
    node ~/Downloads/theme/.nvm/versions/node/v20.0.0; trap_at ~/Downloads/theme/.nvm/nvm.sh
    node ~/Downloads/tool/node
    env=~/Downloads/model/env
    mkdir -p $env/conda-meta $env/lib/python3.12/site-packages/urllib3-1.25.0.dist-info
    printf 'Metadata-Version: 2.1\nName: urllib3\nVersion: 1.25.0\n' > $env/lib/python3.12/site-packages/urllib3-1.25.0.dist-info/METADATA
    for f in conda mamba micromamba python pip; do trap_at $env/bin/$f; done
    # A Node.js of the user, and a folder whose "lib" is a link to it, but whose npm is not.
    node ~/.nvm/versions/node/v20.0.0; printf '#!/bin/sh\nexit 1\n' | tee ~/.nvm/versions/node/v20.0.0/bin/npm ~/.nvm/nvm.sh > /dev/null
    trap_at ~/Downloads/shop/tool/bin/npm; ln -s ../../../.nvm/versions/node/v20.0.0/lib ~/Downloads/shop/tool/lib
    trap_at ~/Downloads/pip.py; cd ~/Downloads
else
    curl -Ls https://micro.mamba.pm/api/micromamba/linux-64/latest | tar -xj -C ~/.local bin/micromamba 2>/dev/null \
        || { sudo apt-get install -qq -y bzip2 >/dev/null 2>&1; curl -Ls https://micro.mamba.pm/api/micromamba/linux-64/latest | tar -xj -C ~/.local bin/micromamba; }
    micromamba create -q -y -r ~/mamba -p ~/mamba/envs/shop -c conda-forge python=3.12 pip brotli-python=1.1.0 jupyter_server=2.14.0 nodejs=22.11
    ~/mamba/envs/shop/bin/python -m pip install -q 'pyjwt==2.8.0'
fi
nopeday fix </dev/null | head -60
echo "=================== with a yes to everything"
if [ "$2" != plain ]; then
    echo 'shop ALL=(ALL) ALL' | sudo tee /etc/sudoers.d/shop >/dev/null; sudo -k
fi
if [ "$2" = screen ]; then
    yes_to() { uv run -q --no-project --with pyte python /tmp/nopeday/eval/screen.py Tr0ub4dor-3 nopeday tui "$@"; }
    yes_to
elif [ "$2" = window ]; then
    mkdir ~/browser; printf '#!/bin/sh\nexec python3 /tmp/nopeday/eval/window.py Tr0ub4dor-3 /tmp/window.log "$@"\n' > ~/browser/google-chrome; chmod +x ~/browser/google-chrome
    yes_to() {
        code=0; DISPLAY=:0 PATH="$HOME/browser:$PATH" python3 -c 'import os, pty, sys; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))' nopeday "$@" </dev/null || code=$?
        cat /tmp/window.log; tail -n 1 /tmp/window.log | grep -q '^OK' || { echo "FAILED: the window"; exit 1; }
        case $code in 0|10|12|13) echo "nopeday ended with $code";; *) echo "FAILED: nopeday ended with $code"; exit 1;; esac
    }
    yes_to
else
    yes_to() { python3 /tmp/yes.py nopeday fix --plain "$@" || true; }
    yes_to
fi
if [ "$1" = system ]; then
    if [ "$2" = plain ]; then  # the others have looked again by themselves, and have offered to change what new terminals use
        case "$(new_terminal)" in "v24.13.1 "*/semver) ;; *) echo "FAILED: new terminals changed before that was known to be safe"; exit 1;; esac
        echo "=================== once more"; yes_to
    fi
    echo "a new terminal finds: $(new_terminal)"
    case "$(new_terminal)" in v24.13.1*|" "*|*" ") echo "FAILED: it does not use the new Node.js, or lost a program"; exit 1;; esac
fi
if [ "$1" = hostile ]; then
    if [ "$2" = screen ]; then yes_to --path ~/Downloads/shop; elif [ "$2" = window ]; then yes_to gui --path ~/Downloads/shop; else yes_to --path ~/Downloads/shop; fi
    [ -e /tmp/TRAP ] && { echo "FAILED: these ran:"; cat /tmp/TRAP; exit 1; }
    echo "nothing out of the downloaded folders ran"
fi
U
command -v python3 >/dev/null || apt-get install -qq -y python3 >/dev/null 2>&1
exec sudo -iu shop bash /tmp/user.sh "$1" "${2:-plain}"
