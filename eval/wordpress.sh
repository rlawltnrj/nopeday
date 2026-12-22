#!/bin/sh
# A real WordPress site with old and new plugins from wordpress.org, served by Apache, in a throwaway container:
#   docker run --rm -v "$PWD":/src:ro -v "$(command -v uv)":/usr/local/bin/uv:ro php:8.2-apache sh /src/eval/wordpress.sh
[ -f /.dockerenv ] && [ -d /src ] || { echo "run this inside a throwaway container, as shown above" >&2; exit 2; }
cp -r /src /tmp/s && uv venv -q -p 3.13 /tmp/v && uv pip install -q --python /tmp/v/bin/python /tmp/s
cd /var/www/html && curl -s https://wordpress.org/wordpress-6.4.1.tar.gz | tar xz --strip-components=1
cat > /tmp/get.py <<'P'
import io, json, sys, urllib.request, zipfile
for item in sys.argv[1:]:
    kind, name, version = item.split("/")
    file = name if version == "latest" else f"{name}.{version}"
    raw = urllib.request.urlopen(f"https://downloads.wordpress.org/{kind}/{file}.zip", timeout=60).read()
    zipfile.ZipFile(io.BytesIO(raw)).extractall(f"/var/www/html/wp-content/{kind}s")
P
/tmp/v/bin/python /tmp/get.py plugin/contact-form-7/5.3.1 plugin/elementor/3.6.0 plugin/woocommerce/8.1.0 plugin/wp-super-cache/1.7.1 \
    plugin/all-in-one-seo-pack/4.1.5.2 plugin/hello-dolly/latest plugin/classic-editor/latest theme/astra/4.6.8 theme/twentytwentyfive/latest
mkdir -p /var/www/html/shop/vendor/composer
echo '{"packages":[{"name":"guzzlehttp/guzzle","version":"7.4.4","install-path":"../guzzlehttp/guzzle"}]}' > /var/www/html/shop/vendor/composer/installed.json
mkdir -p /var/www/html/shop/vendor/guzzlehttp/guzzle
apache2-foreground >/dev/null 2>&1 &
sleep 2
/tmp/v/bin/nopeday scan --json --path /var/www > /tmp/r.json
cat > /tmp/look.py <<'P'
import json
known = {  # from the advisories of the plugins themselves
    "plugin/elementor": {"CVE-2022-1329"}, "plugin/woocommerce": {"CVE-2023-47777"}, "theme/astra": {"CVE-2024-2347"},
    "plugin/hello-dolly": set(), "plugin/classic-editor": set(), "theme/twentytwentyfive": set(),
    "guzzlehttp/guzzle": {"CVE-2022-31090", "CVE-2022-31091"}}
said = " ".join(json.load(open("/tmp/r.json"))["not_checked"])
for name in ("contact-form-7", "wp-super-cache", "all-in-one-seo-pack", "elementor", "woocommerce", "classic-editor", "twentytwentyfive"):
    old = name in ("contact-form-7", "wp-super-cache", "all-in-one-seo-pack", "elementor")
    print("ok   " if (name in said) == old else "WRONG", name, "said to be older than the list:", name in said)
hits = json.load(open("/tmp/r.json"))["hits"]
for name, wanted in known.items():
    mine = [h for h in hits if h["finding"]["what"] == name]
    got = {i for h in mine for i in h["ids"]}
    ok = wanted <= got if wanted else not got
    print("ok   " if ok else "WRONG", name, f"{len(got)} found", f"missing {sorted(wanted - got)}" if wanted - got else "",
          sorted({(h["finding"]["version"], h["finding"]["target"], h["finding"]["running"], h["finding"]["network"]) for h in mine})[-1:])
print([(h["ids"], h["finding"]["what"], h["finding"]["version"], h["finding"]["target"], h["finding"]["running"]) for h in hits if h["ids"] == ["WordPress"]])
P
/tmp/v/bin/python /tmp/look.py
while read -r cve expected; do
    got=$(/tmp/v/bin/nopeday check "$cve" --path /var/www --lang en | sed -n 4p | cut -d: -f1)
    [ "$got" = "$expected" ] && echo "ok    $cve $got" || echo "WRONG $cve $got, expected $expected"
done <<'T'
CVE-2020-35489 UNKNOWN
CVE-2021-24209 ACT NOW
CVE-2022-1329 ACT NOW
CVE-2020-25213 NOT FOUND
CVE-2023-47777 ACT NOW
T
/tmp/v/bin/nopeday scan --path /var/www --lang "${L:-en}" | sed -n 1,24p
