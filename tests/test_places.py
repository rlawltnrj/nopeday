"""Everything beyond npm, Python and Ubuntu: archives, other packages, other distributions, images, languages."""

import ast
import datetime as dt
import io
import json
import os
import re
import tarfile
import time
import zipfile
from pathlib import Path

import pytest
from conftest import Fake

from nopeday import archive, cli, images, judge, lang, machine, packages, report, scan, trackers
from nopeday.net import Client, SourceError
from nopeday.packages import Copy
from nopeday.record import Collector
from nopeday.ubuntu import Tracker
from nopeday.versions import COMPARE, BadVersion, satisfies

CVE, OTHER = "CVE-2030-1111", "CVE-2030-2222"
TODAY = dt.date(2030, 1, 3)


def osv(ident, ecosystem, name, events, aliases=(), **more):
    return {"id": ident, "aliases": list(aliases), "summary": f"about {name}", "published": "2020-01-01T00:00:00Z",
            "affected": [{"package": {"ecosystem": ecosystem, "name": name},
                          "ranges": [{"type": "ECOSYSTEM", "events": events}]}]} | more  # fmt: skip


def zipped(*entries):
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as z:
        for e in entries:
            z.writestr(f"{e['id']}.json", json.dumps(e))
        z.writestr("broken.json", "{")
    return raw.getvalue()


def box(root=None, procs=(), **more):
    inventory = machine.inventory([str(root)]) if root else machine.Inventory()
    system = more.pop("system", ("ubuntu", "noble"))
    return judge.Machine(inventory, list(procs), more.pop("packages", {}), system, "6.8.0", **more)


def write(path, text=""):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


# --- versions of other ecosystems


@pytest.mark.parametrize("scheme, a, b, expected", [
    ("composer", "v1.2.0", "1.2", 0), ("composer", "1.2.0-beta1", "1.2.0", -1), ("composer", "1.2.0-RC2", "1.2.0-beta9", 1),
    ("composer", "1.2.0-p1", "1.2.0", 1), ("composer", "1.10", "1.9", 1),
    ("wordpress", "5.0-beta1", "5.0", -1), ("wordpress", "6.4.10", "6.4.9", 1),
    ("maven", "1.0-alpha-1", "1.0", -1), ("maven", "1.0.Final", "1.0", 0), ("maven", "2.0-SNAPSHOT", "2.0", -1),
    ("maven", "31.1-jre", "31.1", 1), ("maven", "1.0-sp1", "1.0", 1), ("maven", "1.0-m2", "1.0-rc1", -1),
    ("rubygems", "7.0.0.rc1", "7.0.0", -1), ("rubygems", "7.0.0", "7.0", 0), ("rubygems", "1.10.0", "1.9.0", 1),
    ("apk", "1.2.3-r0", "1.2.3-r1", -1), ("apk", "1.2_rc1-r0", "1.2-r0", -1), ("apk", "1.2_p1", "1.2", 1),
    ("apk", "1.2.3a", "1.2.3", 1), ("apk", "1.10-r0", "1.9-r9", 1)])  # fmt: skip
def test_versions(scheme, a, b, expected):
    assert COMPARE[scheme](a, b) == expected
    assert COMPARE[scheme](b, a) == -expected


@pytest.mark.parametrize("scheme, version", [("composer", "dev-main"), ("maven", "${project.version}"), ("apk", "x"),
                                             ("rubygems", ""), ("wordpress", "trunk")])  # fmt: skip
def test_unreadable_versions(scheme, version):
    with pytest.raises(BadVersion):
        satisfies(scheme, version, [("<", "2.0")])


# --- how packages look on a disk


def test_composer_gem_and_wordpress(tmp_path):
    write(tmp_path / "shop/vendor/composer/installed.json",
          json.dumps({"packages": [{"name": "Acme/Demo", "version": "v1.1.0"}, {"broken": 1}]}))  # fmt: skip
    write(tmp_path / "gems/specifications/demo-tool-1.1.0-x86_64-linux.gemspec")
    site = tmp_path / "blog"
    write(site / "wp-includes/version.php", "<?php\n$wp_version = '6.4.1';\n")
    write(site / "wp-content/plugins/demo-form/readme.php", "<?php // nothing")
    write(site / "wp-content/plugins/demo-form/main.php", "<?php\n/**\n * Plugin Name: Demo Form\n * Version: 2.1\n */")
    write(site / "wp-content/themes/plain/style.css", "/*\nTheme Name: Plain\nVersion: 3.0\n*/")
    found = machine.inventory([str(tmp_path)]).copies
    versions = {k: [c.version for c in v] for k, v in found.items()}
    assert versions == {
        ("composer", "acme/demo"): ["v1.1.0"], ("rubygems", "demo-tool"): ["1.1.0"], ("wordpress", "core"): ["6.4.1"],
        ("wordpress", "plugin/demo-form"): ["2.1"], ("wordpress", "theme/plain"): ["3.0"]}  # fmt: skip


def jar(files):
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    return raw.getvalue()


def test_java_archives(tmp_path):
    notes = "#x\ngroupId=org.acme\nartifactId=demo\nversion=1.1.0\n"
    inner = jar({"META-INF/maven/org.acme/demo/pom.properties": notes})
    plain = jar({"org/acme/Main.class": b""})
    (tmp_path / "app.jar").write_bytes(jar({"BOOT-INF/lib/demo-1.1.0.jar": inner, "BOOT-INF/lib/other-2.0.jar": plain}))
    (tmp_path / "broken.jar").write_text("no zip")
    found = machine.inventory([str(tmp_path)]).copies
    assert {k[1]: v[0].version for k, v in found.items()} == {"org.acme:demo": "1.1.0", "?:other": "2.0"}
    assert found["maven", "org.acme:demo"][0].path.endswith("app.jar!/BOOT-INF/lib/demo-1.1.0.jar")


@pytest.mark.parametrize("group, state", [("org.acme", "vulnerable"), ("com.else", None), ("demo", "unknown")])
def test_a_jar_without_notes_needs_the_groups_classes(tmp_path, group, state):
    (tmp_path / "demo-1.1.0.jar").write_bytes(jar({"org/acme/Main.class": b""}))
    record = Collector(Fake({"osv.dev": osv(CVE, "Maven", f"{group}:demo", [{"introduced": "0"}, {"fixed": "1.2.0"}])}))
    found = judge.judge(record.collect(CVE), box(tmp_path, tracker=Tracker("now"))).findings
    assert [f.state for f in found] == ([state] if state else [])


def test_conda_downloads_are_not_installed(tmp_path):
    package = json.dumps({"name": "web", "version": "1.0.0"})
    for store in ("demo-1.0-py312_0", "https/conda.anaconda.org/conda-forge/linux-64/demo-1.0-py312_0"):
        write(tmp_path / "miniforge3/pkgs" / store / "info/index.json", '{"name": "demo", "version": "1.0", "build": "py312_0"}')
        (tmp_path / "miniforge3/pkgs" / store / "lib/python3.12/site-packages/demo-1.0.dist-info").mkdir(parents=True)
        write(tmp_path / "miniforge3/pkgs" / store / "lib/node_modules/web/package.json", package)
    (tmp_path / "miniforge3/lib/python3.12/site-packages/demo-1.0.dist-info").mkdir(parents=True)
    write(tmp_path / "work/pkgs/shop/node_modules/web/package.json", package)  # a project in a folder of that name
    write(tmp_path / "work/pkgs/shop/info/index.json", "{}")
    copies = machine.inventory([str(tmp_path)]).copies
    assert len(copies["pypi", "demo"]) == 1 and [c.root for c in copies["npm", "web"]] == [f"{tmp_path}/work/pkgs/shop"]


def test_a_php_site_is_served_by_the_web_server():
    server = machine.Process(5, "apache2", ["/usr/sbin/apache2"], 0.0, None, None, [])
    copy = Copy("wordpress", "plugin/demo", "/var/www/html/wp-content/plugins/demo", "/var/www/html", "1.0")
    assert judge.users_of(copy, [server])[0] is True
    assert judge.users_of(Copy("wordpress", "x", "/home/u/old/x", "/home/u/old", "1.0"), [server])[0] is None


# --- the archives of everything known


def scanned(root, archives, pages=None, **more):
    client = Fake({"known_exploited": {"vulnerabilities": []}} | (pages or {}), archives)
    m = box(root, tracker=more.pop("tracker", None) or Tracker("now"), **more)
    return scan.scan(client, m, 14, today=TODAY), client


def test_an_old_vulnerability_is_found_and_no_name_is_sent(tmp_path):
    write(tmp_path / "blog/wp-includes/version.php", "$wp_version = '6.4.1';")
    write(tmp_path / "blog/wp-content/plugins/demo-form/demo-form.php", "/*\nPlugin Name: D\nVersion: 2.1\n*/")
    entries = [osv(CVE, "WordPress:Plugin", "demo-form", [{"introduced": "0"}, {"fixed": "2.2"}]),
               osv(OTHER, "WordPress:Plugin", "demo-form", [{"introduced": "0"}, {"last_affected": "2.0"}])]  # fmt: skip
    pages = {"stable-check": {"6.4.1": "insecure", "6.9": "latest"},
             "known_exploited": {"vulnerabilities": [{"cveID": CVE, "dateAdded": "2024-01-01"}]}}  # fmt: skip
    result, client = scanned(tmp_path, {"WordPress": zipped(*entries)}, pages)
    assert {(h.ids[0], h.finding.what, h.exploited) for h in result.hits} == {
        (CVE, "plugin/demo-form", "2024-01-01"), ("WordPress", "core", None)}  # fmt: skip
    fixes = " ".join(h.finding.fix for h in result.hits)
    assert "wp plugin update demo-form" in fixes and "wp core update" in fixes
    assert not any("demo-form" in url for url in client.log)


def test_a_malicious_package_is_urgent_even_when_idle(tmp_path):
    write(tmp_path / "app/node_modules/demo/package.json", '{"name": "demo", "version": "1.0.1"}')
    bad = osv("MAL-2030-1", "npm", "demo", [{"introduced": "1.0.1"}, {"fixed": "1.0.2"}])
    result, _ = scanned(tmp_path, {"npm": zipped(bad)})
    assert [(h.tier, h.malicious) for h in result.hits] == [("urgent", True)]
    assert "password" in result.hits[0].finding.fix
    write(tmp_path / "app/node_modules/demo/package.json", '{"name": "demo", "version": "1.0.3"}')
    assert not scanned(tmp_path, {"npm": zipped(bad)})[0].hits


def test_two_databases_about_one_cve_are_one_hit(tmp_path):
    (tmp_path / "env/lib/python3.12/site-packages/demo-1.0.dist-info").mkdir(parents=True)
    events = [{"introduced": "0"}, {"fixed": "2.0"}]
    entries = [osv("GHSA-2222-3333-4444", "PyPI", "Demo", events, [CVE]), osv("PYSEC-2030-1", "PyPI", "demo", events, [CVE]),
               osv("GHSA-5555-3333-4444", "PyPI", "demo", events, [OTHER], withdrawn="2030-01-01")]  # fmt: skip
    result, _ = scanned(tmp_path, {"PyPI": zipped(*entries)})
    assert [h.ids for h in result.hits] == [[CVE]]


def test_an_old_archive_is_used_and_said(tmp_path):
    client = Fake({}, {"npm": zipped(osv(CVE, "npm", "demo", [{"introduced": "0"}]))})
    path, warning = archive.prepare(client, "npm")
    assert not warning and list(archive.look_up(path, ["demo", "x' OR 1=1"])) == ["demo"]
    old = path.stat().st_mtime - 10 * 86400
    os.utime(path, (old, old))
    client.archives = {}
    assert time.strftime("list of %Y-%m-%d %H:%M was used", time.localtime(old)) in archive.prepare(client, "npm")[1] and client.outdated == {"npm": old}
    path.unlink()
    with pytest.raises(SourceError):
        archive.prepare(client, "npm")
    assert [p.name for p in client.cache.glob("*.part*")] == []


def known(client, *names):
    """What the database says after it was brought up to date, as if two hours had passed."""
    path = client.cache / "osv-npm.sqlite"
    if path.exists():
        os.utime(path, (time.time() - 7200,) * 2)
    client.log.clear()
    path, warning = archive.prepare(client, "npm")
    found = archive.look_up(path, names)
    return {n: sorted((e["id"], e["affected"][0]["ranges"][0]["events"][-1].get("fixed")) for e in found.get(n, [])) for n in names}, warning


def test_what_is_new_today_is_known_today():
    def entry(ident, name, fixed, **more):
        return osv(ident, "npm", name, [{"introduced": "0"}, {"fixed": fixed}], modified="2030-01-01T00:00:00.120Z", **more)

    first = [entry("GHSA-1", "demo", "1.1"), entry("GHSA-2", "demo", "1.2"), entry("GHSA-3", "other", "1.3"), entry("GHSA-4", "other", "1.4")]
    client = Fake({}, {"npm": zipped(*first)})
    assert known(client, "demo", "other") == ({"demo": [("GHSA-1", "1.1"), ("GHSA-2", "1.2")], "other": [("GHSA-3", "1.3"), ("GHSA-4", "1.4")]}, "")
    assert known(client, "demo")[0] and len(client.log) == 1  # nothing has changed: only the list was read
    archive.prepare(client, "npm")
    assert len(client.log) == 1  # and within an hour not even that
    client.changes["npm"] = {
        "MAL-5": entry("MAL-5", "fresh", "9"), "GHSA-1": entry("GHSA-1", "demo", "1.1.5") | {"modified": "2030-01-02T00:00:00Z"},
        "GHSA-2": None, "GHSA-3": entry("GHSA-3", "other", "1.3", withdrawn="2030-01-02T00:00:00Z") | {"modified": "2030-01-02T00:00:00Z"},
        "GHSA-4": entry("GHSA-4", "other", "1.4") | {"modified": "2030-01-01T00:00:00.12Z"}, "../npm/x": b"{}"}  # fmt: skip
    found, warning = known(client, "demo", "other", "fresh")
    assert found == {"demo": [("GHSA-1", "1.1.5")], "other": [("GHSA-4", "1.4")], "fresh": [("MAL-5", "9")]}
    assert sorted(u.split("/npm/")[1] for u in client.log) == ["GHSA-1.json", "GHSA-3.json", "MAL-5.json", "modified_id.csv"]  # all that changed, and no more
    assert "1 new or changed entries for npm" in warning  # a name that is none is not fetched, and that is said
    del client.changes["npm"]["../npm/x"]
    assert known(client, "demo", "other", "fresh") == (found, "") and len(client.log) == 1
    assert not list(client.cache.glob("*part*"))


def test_changes_that_cannot_be_read_come_next_time():
    client = Fake({}, {"npm": zipped(osv("GHSA-1", "npm", "demo", [{"introduced": "0"}, {"fixed": "1"}]))})
    known(client, "demo")
    fresh = osv("MAL-5", "npm", "fresh", [{"introduced": "0"}, {"fixed": "9"}], modified="2030-01-02T00:00:00Z")
    client.changes["npm"] = {"MAL-5": SourceError("down"), "MAL-6": fresh | {"id": "MAL-6"}, "MAL-7": b"{", "MAL-8": fresh}  # the last one is somebody else's
    found, warning = known(client, "demo", "fresh")
    assert found == {"demo": [("GHSA-1", "1")], "fresh": [("MAL-6", "9")]} and "3 new or changed entries" in warning
    client.changes["npm"] = {"MAL-5": fresh, "MAL-6": fresh | {"id": "MAL-6"}}
    client.log.clear()
    archive.prepare(client, "npm")  # at once, not in an hour
    assert [u.split("/npm/")[1] for u in client.log] == ["modified_id.csv", "MAL-5.json"]
    assert known(client, "fresh") == ({"fresh": [("MAL-5", "9"), ("MAL-6", "9")]}, "")
    client.changes["npm"] = {f"MAL-{n}": SourceError("down") for n in range(10, 410)}
    assert "400 new" in known(client, "fresh")[1] and len(client.log) < 100  # it does not wait for each one


@pytest.mark.parametrize("bad", [b"{", b"[]", b"null", b"", {"id": "GHSA-1"}, {"id": "GHSA-2"}, {"modified": "2030-01-01T00:00:00Z"}, {"affected": 5}, {"affected": [[]]}])
def test_a_damaged_or_old_answer_removes_nothing(bad):
    """The list of changes says that there is something new, but the answer is not that: what is known stays, and it is asked again."""
    first = osv("GHSA-1", "npm", "demo", [{"introduced": "0"}, {"fixed": "1"}], modified="2030-01-01T00:00:00Z")
    client = Fake({}, {"npm": zipped(first)})
    assert known(client, "demo") == ({"demo": [("GHSA-1", "1")]}, "")
    second = osv("GHSA-1", "npm", "demo", [{"introduced": "0"}, {"fixed": "2"}], modified="2030-01-02T00:00:00Z")
    if isinstance(bad, dict):
        bad = json.dumps(bad if set(bad) == {"id"} and bad["id"] == "GHSA-1" else second | bad).encode()
    client.changes["npm"] = {"GHSA-1": bad}  # listed with the time of the second one
    for _ in range(2):
        found, warning = known(client, "demo")
        assert found == {"demo": [("GHSA-1", "1")]} and "1 new or changed entries" in warning
        assert [u.split("/npm/")[1] for u in client.log] == ["modified_id.csv", "GHSA-1.json", "GHSA-1.json"]
    client.changes["npm"] = {"GHSA-1": second}
    assert known(client, "demo") == ({"demo": [("GHSA-1", "2")]}, "")
    client.changes["npm"] = {"GHSA-1": second | {"withdrawn": "2030-01-03T00:00:00Z", "modified": "2030-01-03T00:00:00Z"}}
    assert known(client, "demo") == ({"demo": []}, "")  # and one that is withdrawn does go


def test_github_fills_what_an_old_list_lacks(tmp_path):
    (tmp_path / "node_modules/demo").mkdir(parents=True)
    (tmp_path / "node_modules/demo/package.json").write_text('{"name": "demo", "version": "1.0.0"}')
    client, archives = Fake({}), {"npm": zipped(osv(CVE, "npm", "demo", [{"introduced": "0"}]))}
    client.archives = archives

    def asked():
        client.log.clear()
        result = scan.scan(client, box(tmp_path), 30)
        return result.oldest, next(u for u in client.log if "api.github.com/advisories" in u)

    def since(days):
        return str(dt.datetime.now(dt.UTC).date() - dt.timedelta(days=days))

    oldest, url = asked()
    assert oldest == float("inf") and since(4) in url
    path = client.cache / "osv-npm.sqlite"
    old = path.stat().st_mtime - 10 * 86400
    os.utime(path, (old, old))
    client.archives = {}
    oldest, url = asked()
    assert oldest == old and since(15) in url
    client.archives = archives
    assert asked()[0] == float("inf")


def test_a_list_that_cannot_be_true_removes_nothing(monkeypatch):
    many = [osv(f"GHSA-{n}", "npm", "demo", [{"introduced": "0"}, {"fixed": str(n)}]) for n in range(200)]
    client = Fake({}, {"npm": zipped(*many)})
    assert len(known(client, "demo")[0]["demo"]) == 200
    client.changes["npm"] = {f"GHSA-{n}": None for n in range(100)}
    found, warning = known(client, "demo")
    assert len(found["demo"]) == 200 and "does not fit" in warning
    monkeypatch.setattr(Fake, "osv", lambda self, ecosystem, file: b"")
    assert len(known(client, "demo")[0]["demo"]) == 200 and "no list of changes" in known(client, "demo")[1]


def test_many_changes_are_one_download(monkeypatch):
    monkeypatch.setattr(archive, "MANY", 5)
    client = Fake({}, {"npm": zipped(osv("GHSA-1", "npm", "demo", [{"introduced": "0"}, {"fixed": "1"}]))})
    known(client, "demo")
    client.archives["npm"] = zipped(*(osv(f"GHSA-{n}", "npm", "demo", [{"introduced": "0"}, {"fixed": str(n)}]) for n in range(1, 9)))
    found, warning = known(client, "demo")
    assert len(found["demo"]) == 8 and not warning and [u.split("/npm/")[1] for u in client.log] == ["modified_id.csv", "all.zip", "modified_id.csv"]


def test_cvss_scores():
    def score(vector):
        return archive.cvss3(dict(p.split(":") for p in vector.split("/")))

    assert score("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert score("AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N") == 5.4
    assert score("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10
    assert score("AV:N/AC:L") is None


def test_google_storage_is_only_open_for_the_archives():
    with pytest.raises(SourceError):
        Client().fetch("https://storage.googleapis.com/somebody/else")


# --- one advisory, several CVEs


def test_an_advisory_about_two_cves_does_not_lend_its_range(tmp_path):
    # Seen on real data (mistune): 3.2.1 fixed one of the two, and 3.2.1 was called vulnerable to it.
    (tmp_path / "env/lib/python3.12/site-packages/demo-3.2.1.dist-info").mkdir(parents=True)
    pages = {
        f"vulns/{CVE}": {"id": CVE, "aliases": [OTHER, "GHSA-2222-3333-4444"]},
        "vulns/GHSA": osv("GHSA-2222-3333-4444", "PyPI", "demo", [{"introduced": "0"}, {"fixed": "3.2.2"}], [CVE, OTHER]),
        "cveawg": {"cveMetadata": {}, "containers": {"cna": {"affected": [
            {"product": "demo", "versions": [{"version": "0", "lessThan": "3.2.1", "status": "affected"}]}]}}},
    }  # fmt: skip
    record = Collector(Fake(pages)).collect(CVE)
    assert judge.judge(record, box(tmp_path, tracker=Tracker("now"))).verdict == judge.FIXED
    del pages["cveawg"]
    record = Collector(Fake(pages)).collect(CVE)
    assert judge.judge(record, box(tmp_path, tracker=Tracker("now"))).verdict == judge.PRESENT


# --- other distributions


def debian(status, **more):
    release = {"status": status, "repositories": {"trixie": "1.0-3", "trixie-security": "1.0-2+deb13u1"}} | more
    data = {"demo": {CVE: {"description": "d", "releases": {"trixie": release}}}}
    return trackers.load(Fake({"security-tracker": data}), ("debian", "trixie"))


@pytest.mark.parametrize("tracker, version, state", [
    (debian("resolved", fixed_version="1.0-2+deb13u1"), "1.0-2", "vulnerable"),
    (debian("resolved", fixed_version="1.0-2+deb13u1"), "1.0-3", "fixed"),
    (debian("resolved", fixed_version="0"), "1.0-1", "fixed"),
    (debian("open"), "1.0-1", "vulnerable"),
    (debian("undetermined"), "1.0-1", "unknown"),
    (debian("open"), "9.0-1", "unknown")])  # fmt: skip
def test_debian(tracker, version, state):
    entry = machine.Installed("demo", version, ["demo"])
    m = box(packages={"demo": [entry]}, system=("debian", "trixie"), tracker=tracker)
    assert judge.judge_package(entry, tracker.status("demo", CVE), m, usage=False).state == state


def test_a_release_debian_does_not_list_is_an_error():
    data = {"demo": {CVE: {"releases": {"trixie": {"status": "open"}}}}}
    with pytest.raises(SourceError):
        trackers.load(Fake({"security-tracker": data}), ("debian", "buster"))
    with pytest.raises(SourceError):
        trackers.load(Fake({}), ("debian", "../x"))


APK = "P:demo-libs\nV:1.0-r1\no:demo\n\nP:other\nV:2\n"
SECDB = {
    "packages": [{"pkg": {"name": "demo", "secfixes": {"1.0-r2": [f"{CVE} GHSA-x"], "0": [OTHER]}}}, {"pkg": None}]
}


def test_alpine():
    tracker = trackers.load(Fake({"secdb": SECDB}), ("alpine", "v3.20"))
    entry = machine.apk_installed(APK)["demo"][0]
    m = box(packages={"demo": [entry]}, system=("alpine", "v3.20"), tracker=tracker)
    assert judge.judge_package(entry, tracker.status("demo", CVE), m, usage=False).fix == "apk upgrade demo-libs"
    assert tracker.status("demo", OTHER).state == "not-vulnerable"


@pytest.mark.parametrize("text, expected", [
    ("ID=alpine\nVERSION_ID=3.20.3\n", ("alpine", "v3.20")), ('ID="debian"\nVERSION_CODENAME=trixie\n', ("debian", "trixie")),
    ("ID=fedora\nVERSION_ID=43\n", None), ("ID=alpine\nVERSION_ID=edge\n", None)])  # fmt: skip
def test_which_system(tmp_path, text, expected):
    assert machine.system(str(write(tmp_path / "os-release", text))) == expected


def test_end_of_support(tmp_path, monkeypatch):
    monkeypatch.undo()
    write(
        tmp_path / "ubuntu.csv", "version,codename,series,created,release,eol,eol-server\n1,N,noble,x,y,2029-05-31,\n"
    )
    assert machine.end_of_support(("ubuntu", "noble"), str(tmp_path)) == dt.date(2029, 5, 31)
    assert machine.end_of_support(("ubuntu", "x"), str(tmp_path)) is None


# --- container images


def layer(files, links=()):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for name, text in files.items():
            info, data = tarfile.TarInfo(name), text if isinstance(text, bytes) else text.encode()
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for name, target in links:
            info = tarfile.TarInfo(name)
            info.type, info.linkname = tarfile.SYMTYPE, target
            tar.addfile(info)
    return raw.getvalue()


def saved(*layers):
    names = [f"blobs/sha256/{n}" for n in range(len(layers))]
    manifest = json.dumps([{"Layers": names}]).encode()
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for name, data in [
            *zip(names, layers, strict=True),
            ("blobs/sha256/config", b"{}"),
            ("manifest.json", manifest),
        ]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return raw.getvalue()


def unpacked(tmp_path, *layers):
    (tmp_path / "store").mkdir()
    files = images._unpack(io.BytesIO(saved(*layers)), tmp_path / "store", set()).files
    return images._contents(files, tmp_path)


STATUS = "Package: demo\nStatus: install ok installed\nVersion: 1.0-1+b2\n\nPackage: gone\nStatus: deinstall ok config-files\nVersion: 1\n"
ALPINE = {"etc/os-release": "ID=alpine\nVERSION_ID=3.20.1\n", "lib/apk/db/installed": APK}


def test_later_layers_replace_and_delete(tmp_path):
    demo, other = "app/node_modules/demo/package.json", "app/node_modules/other/package.json"
    base = layer({"etc/os-release": "ID=debian\nVERSION_CODENAME=trixie\n", "var/lib/dpkg/status": STATUS,
                  demo: '{"name": "demo", "version": "1.0.0"}', other: '{"name": "other", "version": "1.0.0"}',
                  "old/lib/python3.12/site-packages/x-1.0.dist-info/METADATA": ""})  # fmt: skip
    top = layer(
        {demo: '{"name": "demo", "version": "2.0.0"}', "app/node_modules/.wh.other": "", "old/.wh..wh..opq": ""}
    )
    data = unpacked(tmp_path, base, top)
    assert [(c[1], c[2], c[4]) for c in data["copies"]] == [("demo", "/app/node_modules/demo", "2.0.0")]
    assert data["system"] == ("debian", "trixie")
    assert {k: v[0]["version"] for k, v in data["packages"].items()} == {"demo": "1.0-1"}


def test_an_image_cannot_write_outside_its_folder(tmp_path):
    evil = layer({"../../../escaped/node_modules/demo/package.json": '{"name": "demo", "version": "1.0.0"}'},
                 [("app/node_modules/link/package.json", "/etc/passwd")])  # fmt: skip
    data = unpacked(tmp_path / "work" if (tmp_path / "work").mkdir() is None else tmp_path, evil)
    assert [c[2] for c in data["copies"]] == ["/escaped/node_modules/demo"]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["work"]


def test_a_cut_off_image_is_an_error(tmp_path):
    (tmp_path / "store").mkdir()
    raw = saved(layer(ALPINE))
    with pytest.raises((images.ImageError, tarfile.TarError, OSError)):
        images._unpack(io.BytesIO(raw[: len(raw) // 3]), tmp_path / "store", set())


def test_findings_in_an_image(tmp_path, capsys):
    data = json.loads(json.dumps(unpacked(tmp_path, layer(ALPINE))))
    image = images.as_machine(images.Image("ab" * 32, "shop:1", True, True), data)
    client = Fake({"secdb": SECDB, "known_exploited": {"vulnerabilities": [{"cveID": CVE, "dateAdded": "2029-01-01"}]}})
    result = scan.scan(client, box(tracker=Tracker("now")), 14, [image], TODAY)
    assert [(h.finding.image, h.tier, h.finding.network) for h in result.hits] == [("shop:1", "urgent", True)]
    report.show_scan(result, result.hits, False, 8)
    out = capsys.readouterr().out
    assert "docker pull shop:1" in out and "1 system packages with a waiting fix" in out


def test_ports():
    assert images._exposed({"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "80"}]}, "bridge")
    assert not images._exposed({"80/tcp": [{"HostIp": "127.0.0.1"}], "90/tcp": None}, "bridge")
    assert images._exposed(None, "host") and not images._exposed(None, "bridge")


# --- languages


SOURCE = Path(cli.__file__).parent


def texts():
    found = set()
    for file in SOURCE.glob("*.py"):
        for node in ast.walk(ast.parse(file.read_text())):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in ("t", "N")
                and node.args
            ):
                if isinstance(node.args[0], ast.Constant):
                    found.add(node.args[0].value)
    return found


def fields(text):
    return sorted(re.findall(r"\{\w+\}", text))


@pytest.mark.parametrize("code", [c for c in lang.LANGUAGES if c != "en"])
def test_every_text_is_translated(code):
    catalog = lang.load(code)
    assert sorted(texts() - catalog.keys()) == [], "not translated"
    assert sorted(catalog.keys() - texts()) == [], "no longer used"
    for text, shown in catalog.items():
        assert fields(text) == fields(shown), text
        for command in re.findall(r"nopeday (?:check|scan|last|watch|schedule|advise|usage)\b|--[a-z]\w+|wsl --\w+|docker \w+(?: --\w+)?|sudo [\w -]+", text):
            assert command.strip() in shown, text


@pytest.mark.parametrize("env, release, windows, expected", [
    ({"LANG": "ko_KR.UTF-8"}, "", None, "ko"), ({"LANG": "sv_SE.UTF-8"}, "", None, "en"),
    ({"LANG": "ko_KR.UTF-8", "LC_ALL": "de_DE.UTF-8"}, "", None, "de"), ({"LANG": "C.UTF-8", "LANGUAGE": "xx:fr"}, "", None, "fr"),
    ({"LANG": "C.UTF-8"}, "6.6-microsoft-standard-WSL2", "ja-JP", "ja"), ({"LANG": "C.UTF-8"}, "6.8-generic", "ja-JP", "en"),
    ({"LANG": "zh_CN.UTF-8", "NOPEDAY_LANG": "es"}, "", None, "es"), ({}, "6.6-microsoft", None, "en")])  # fmt: skip
def test_the_language_follows_the_computer(monkeypatch, env, release, windows, expected):
    for name in ("LANG", "LC_ALL", "LC_MESSAGES", "LANGUAGE", "NOPEDAY_LANG"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(lang, "_windows", lambda: windows)
    assert lang.detect(release) == expected


def test_braces_in_public_text_are_only_text():
    assert lang.t("{0.__class__} {x}") == "{0.__class__} {x}"


def test_odd_files_are_named_and_never_end_the_search(tmp_path):
    write(tmp_path / "vendor/composer/installed.json", "[1, {}]")
    write(tmp_path / "bad/composer/installed.json", '{"packages": 5}')
    write(tmp_path / "a-1.0.jar", "no zip")
    assert packages.gem(str(tmp_path / "x.gemspec")) is None
    found = machine.inventory([str(tmp_path)])
    assert sorted(os.path.basename(p) for p in found.unread) == ["a-1.0.jar", "installed.json"]


# --- Python, Node.js and PHP themselves


def test_runtimes(tmp_path):
    write(tmp_path / ".nvm/versions/node/v24.1.0/include/node/node_version.h",
          "#define NODE_MAJOR_VERSION 24\n#define NODE_MINOR_VERSION 1\n#define NODE_PATCH_VERSION 0\n")  # fmt: skip
    write(tmp_path / "py/include/python3.12/patchlevel.h", '#define PY_VERSION      "3.12.3+"\n')
    write(tmp_path / "miniforge3/pkgs/python-3.1-h1_0/info/index.json", '{"name": "python", "version": "3.1", "build": "h1_0"}')
    write(tmp_path / "miniforge3/pkgs/python-3.1-h1_0/include/python3.12/patchlevel.h", '#define PY_VERSION "3.12.1"\n')
    write(tmp_path / "p/include/php/main/php_version.h", '#define PHP_VERSION "8.2.1"\n')
    fixed = [{"introduced": "0"}, {"fixed": "22.9.0"}, {"introduced": "23.0.0"}, {"fixed": "24.2.0"}]
    entries = [osv("BIT-node-2030-1111", "Bitnami", "node", fixed, [CVE]),
               osv("BIT-python-2030-2222", "Bitnami", "python", [{"introduced": "0"}, {"fixed": "3.16.0"}], [OTHER]),
               osv("BIT-nginx-2030-1", "Bitnami", "nginx", [{"introduced": "0"}])]  # fmt: skip
    result, _ = scanned(tmp_path, {"Bitnami": zipped(*entries)})
    found = {h.finding.what: (h.ids[0], h.finding.version, h.finding.target) for h in result.hits}
    assert found == {"node": (CVE, "24.1.0", "24.2.0"), "python": (OTHER, "3.12.3", "")}
    fixes = {h.finding.what: h.finding.fix for h in result.hits}
    assert fixes["node"].startswith("nvm install 24\n") and not fixes["python"]


def test_check_asks_for_the_runtime_a_record_names(tmp_path):
    write(tmp_path / "n/include/node/node_version.h",
          "#define NODE_MAJOR_VERSION 24\n#define NODE_MINOR_VERSION 1\n#define NODE_PATCH_VERSION 0\n")  # fmt: skip
    pages = {"cveawg": {"cveMetadata": {}, "containers": {"cna": {"affected": [{"vendor": "nodejs", "product": "node"}]}}},
             "BIT-node-2030-1111": osv("BIT-node-2030-1111", "Bitnami", "node", [{"introduced": "0"}, {"fixed": "24.2.0"}])}  # fmt: skip
    running = machine.Process(3, "node", ["node", "x"], 0.0, str(tmp_path / "n/bin/node"), "/", [("0.0.0.0", 80)])
    found = judge.judge(Collector(Fake(pages)).collect(CVE), box(tmp_path, [running], tracker=Tracker("now")))
    assert (found.verdict, found.findings[0].sure) == (judge.ACT, True)


def test_an_urgent_place_is_reported_once_with_one_command(capsys):
    def hit(cve, name, target, exploited):
        f = judge.Finding(name, f"/srv/a/node_modules/{name}", "1.0.0", "vulnerable", True, True, kind="npm", root="/srv/a",
                          target=target, fix="yes")  # fmt: skip
        return scan.Hit([cve], "t", "medium", "2020-01-01", exploited, f)

    result = scan.Scan("2030-01-01")
    result.hits = [
        hit("CVE-1", "x", "1.0.1", "2030-01-01"),
        hit("CVE-2", "x", "1.0.5", None),
        hit("CVE-3", "y", "2.0.0", None),
    ]
    report.show_scan(result, result.hits, False, 8)
    out = capsys.readouterr().out
    assert out.count("/srv/a (npm)") == 1 and "npm audit fix" in out and "x 1.0.0 -> 1.0.5" in out
    assert "A fix is waiting" not in out


def test_a_series_without_support_is_said(tmp_path):
    for name, version in (("a", "7.4.33"), ("b", "8.1.20"), ("c", "8.4.1"), ("d", "9.0.1")):
        write(tmp_path / name / "include/php/main/php_version.h", f'#define PHP_VERSION "{version}"\n')
    result = scan.Scan("")
    scan._old_runtimes([box(tmp_path)], dt.date(2026, 6, 1), result)
    said = " ".join(result.notes)
    assert "7.4.33" in said and "8.1.20" in said and "8.4.1" not in said and "9.0.1" not in said


# --- what a fresh machine of another kind says


def test_an_unsupported_distribution_is_never_just_zero(tmp_path, capsys):
    client = Fake({"known_exploited": {"vulnerabilities": []}})
    result = scan.scan(client, box(tmp_path, packages=None, system=("fedora", "43")), 14, today=TODAY)
    assert any("this distribution" in g for g in result.lasting)
    report.show_scan(result, result.hits, False, 8)
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("0 known") and "Not checked:" in lines[1:4]


def test_waiting_system_updates_count_and_come_with_a_command(capsys):
    result = scan.Scan("2030-01-01")
    f = judge.Finding(
        "musl", "system package (musl)", "1.0-r0", "vulnerable", None, None, kind="system", fix="apk upgrade musl"
    )
    result.updates["musl 1.0-r0"] = (f, ["CVE-1", "CVE-2"])
    report.show_scan(result, [], False, 8)
    out = capsys.readouterr().out
    assert out.startswith("2 known") and "fix: apk update && apk upgrade" in out and "sudo apt" not in out


def test_a_system_version_that_cannot_be_compared_is_said():
    result = scan.Scan("")
    assert not scan._older(box(), "1.0", "not a version", result)
    assert "not a version" in result.gaps[0]


# --- is it running?


@pytest.mark.parametrize("args, exe, cwd, venv, expected", [
    ([".venv/bin/python", "-m", "flask", "run"], "/uv/python3.13", "/srv/a", "", True),
    (["/srv/a/.venv/bin/python", "/srv/a/.venv/bin/gunicorn"], "/usr/bin/python3.12", "/", "", True),
    (["python", "app.py"], "/usr/bin/python3.12", "/tmp", "/srv/a/.venv", True),
    (["python", "app.py"], "/usr/bin/python3.12", "/srv/b", "/srv/b/.venv", False),
    (["python3", "app.py"], None, None, "", None),  # another user's: its environment cannot be seen
    (["/usr/bin/python3", "x.py"], None, None, "", False),
    (["uwsgi", "--ini", "a.ini"], "/usr/bin/uwsgi", "/", "", None),
])  # fmt: skip
def test_python_programs_and_their_environment(args, exe, cwd, venv, expected):
    p = machine.Process(1, args[0].rsplit("/", 1)[-1], args, 0.0, exe, cwd, venv=venv)
    copy = Copy("pypi", "flask", "/srv/a/.venv/lib/python3.13/site-packages/flask-1.dist-info", "/srv/a/.venv", "1")
    assert judge.users_of(copy, [p])[0] is expected


def test_node_started_from_the_folder_above():
    copy = Copy("npm", "x", "/srv/a/node_modules/x", "/srv/a", "1")
    for word, expected in (("a/server.js", True), ("b/server.js", False)):
        p = machine.Process(1, "node", ["node", word], 0.0, "/usr/bin/node", "/srv")
        assert judge.users_of(copy, [p])[0] is expected


def test_only_the_environment_folder_is_kept_from_a_process(tmp_path):
    folder = tmp_path / "7"
    folder.mkdir()
    (folder / "cmdline").write_bytes(b"python\0app.py\0")
    (folder / "stat").write_text("7 (python) S " + " ".join(["0"] * 30))
    (folder / "environ").write_bytes(b"SECRET=hunter2\0VIRTUAL_ENV=/srv/a/.venv\0")
    os.symlink("/usr/bin/python3", folder / "exe")
    os.symlink("/srv/a", folder / "cwd")
    (found,) = machine.processes(str(tmp_path))
    assert found.venv == "/srv/a/.venv" and "hunter2" not in repr(found)


def test_wordpress_plugins_older_than_the_public_list(tmp_path):
    write(tmp_path / "blog/wp-includes/version.php", "$wp_version = '6.4.1';")
    for name, tested in (("old-form", "5.6"), ("new-form", "6.8")):
        write(tmp_path / f"blog/wp-content/plugins/{name}/{name}.php", "/*\nPlugin Name: D\nVersion: 2.1\n*/")
        write(tmp_path / f"blog/wp-content/plugins/{name}/readme.txt", f"=== D ===\nTested up to: {tested}\n")
    entries = [osv(CVE, "WordPress:Plugin", "new-form", [{"introduced": "0"}, {"last_affected": "2.4"}]),
               osv(OTHER, "WordPress:Plugin", "new-form", [{"introduced": "0"}, {"fixed": "2.2"}])]  # fmt: skip
    result, _ = scanned(tmp_path, {"WordPress": zipped(*entries)}, {"stable-check": {"6.4.1": "latest"}})
    (gap,) = [g for g in result.gaps if "2022" in g]
    assert "old-form 2.1" in gap and "new-form" not in gap
    assert {h.finding.target for h in result.hits} == {">2.4", "2.2"} and all(h.finding.fix for h in result.hits)
    assert report.target(result.hits) == ">2.4"


def test_an_old_plugin_says_what_to_do_when_no_newer_version_exists(tmp_path, capsys):
    write(tmp_path / "blog/wp-includes/version.php", "$wp_version = '6.4.1';")
    write(tmp_path / "blog/wp-content/plugins/new-form/new-form.php", "/*\nPlugin Name: D\nVersion: 2.1\n*/")
    entry = osv(CVE, "WordPress:Plugin", "new-form", [{"introduced": "0"}, {"last_affected": "2.4"}])
    result, _ = scanned(tmp_path, {"WordPress": zipped(entry)}, {"stable-check": {"6.4.1": "latest"}})
    report.show_scan(result, result.hits, False, 8)
    out = " ".join(capsys.readouterr().out.split())
    assert (
        "2.1 -> newer than 2.4" in out
        and "nothing newer than plugin/new-form 2.4" in out
        and "no fixed version yet" not in out
    )


@pytest.mark.parametrize("versions, verdict", [
    ([{"version": "n/a", "status": "affected"}], judge.UNKNOWN),
    ([{"version": "0", "lessThan": "2.0", "versionType": "custom", "status": "affected"}], judge.FIXED),
    ([{"version": "0", "lessThan": "2.2", "versionType": "custom", "status": "affected"}], judge.PRESENT),
])  # fmt: skip
def test_check_finds_a_plugin_through_the_links_of_an_old_record(tmp_path, versions, verdict):
    write(tmp_path / "blog/wp-includes/version.php", "$wp_version = '6.4.1';")
    write(tmp_path / "blog/wp-content/plugins/demo-form/demo-form.php", "/*\nPlugin Name: D\nVersion: 2.1\n*/")
    cna = {"affected": [{"vendor": "x", "product": "Demo", "versions": versions}],
           "references": [{"url": "https://wordpress.org/plugins/demo-form/#developers"}]}  # fmt: skip
    record = Collector(Fake({"cveawg": {"cveMetadata": {}, "containers": {"cna": cna}}})).collect(CVE)
    assert judge.judge(record, box(tmp_path, tracker=Tracker("now"))).verdict == verdict
