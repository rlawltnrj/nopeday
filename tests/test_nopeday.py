import datetime as dt
import io
import json
import lzma
import zipfile

import pytest

from nopeday import advise, cli, fresh, judge, machine, scan, schedule
from nopeday.net import Client, SourceError
from nopeday.record import Collector, Component, Record, Text, workaround_section
from nopeday.ubuntu import Status, Tracker, from_page
from nopeday.versions import BadVersion, cmp_dpkg, cmp_semver, kernel_status, parse_range, satisfies

CVE = "CVE-2030-1111"


class Fake(Client):
    """Answers from a dict; everything else is a 404. An exception as a value is raised."""

    def __init__(self, pages):
        super().__init__()
        self.pages = pages

    def fetch(self, url, ttl=0, timeout=None):
        self.log.append(url)
        page = next((v for k, v in self.pages.items() if k in url), None)
        if isinstance(page, Exception):
            raise page
        return page if isinstance(page, bytes) or page is None else json.dumps(page).encode()


def advisory(name="demo", rng=">= 1.0.0, < 1.2.0", eco="npm", **more):
    return {"ghsa_id": "GHSA-2222-3333-4444", "cve_id": CVE, "summary": "Bad", "description": "Text", "severity": "high",
            "published_at": "2030-01-02T00:00:00Z",
            "vulnerabilities": [{"package": {"ecosystem": eco, "name": name}, "vulnerable_version_range": rng}]} | more  # fmt: skip


def install_npm(root, name, version, dev=None):
    folder = root / "node_modules" / name
    folder.mkdir(parents=True)
    (folder / "package.json").write_text(json.dumps({"name": name, "version": version}))
    if dev is not None:
        lock = root / "node_modules/.package-lock.json"
        lock.write_text(json.dumps({"packages": {f"node_modules/{name}": {"version": version, "dev": dev}}}))
    return folder


def box(root=None, procs=(), **more):
    inv = machine.inventory([str(root)]) if root else machine.Inventory()
    return judge.Machine(
        inv, list(procs), more.pop("packages", {}), "noble", more.pop("kernel", "6.8.0-1-generic"), **more
    )


def proc(args, exe="/usr/bin/node", cwd="/", ports=(), pid=7, started=0.0, libraries=frozenset()):
    return machine.Process(
        pid, exe.rsplit("/", 1)[-1] if exe else "x", args, started, exe, cwd, list(ports), set(libraries)
    )


def tracker(cves, version="1.0-1", source="demo"):
    return Tracker("now", {source: {"source_versions": {version: {"pocket": "release"}, "1.0-2": {"pocket": "security"}},
                                    "cves": cves}},
                   {c: {"published_at": "2030-01-02T00:00:00Z", "description": "d", "ubuntu_priority": "high"} for c in cves})  # fmt: skip


# --- versions


def test_semver_prereleases_and_numbers():
    assert cmp_semver("1.10.0", "1.9.9") == 1
    assert cmp_semver("1.0.0-rc.2", "1.0.0-rc.10") == -1
    assert cmp_semver("1.0.0-rc.1", "1.0.0") == -1
    assert cmp_semver("1.0.0+a", "1.0.0+b") == 0


def test_unreadable_versions_are_an_error_not_an_answer():
    with pytest.raises(BadVersion):
        satisfies("npm", "workspace:*", [("<", "2.0.0")])
    with pytest.raises(BadVersion):
        satisfies("npm", "git+ssh", [])
    with pytest.raises(BadVersion):
        parse_range("all versions")
    with pytest.raises(BadVersion):
        cmp_dpkg("--help", "1")


def test_kernel_ranges_follow_stable_branches():
    ranges = [{"defaultStatus": "affected", "versions": [
        {"version": "5.1", "status": "affected"},
        {"version": "0", "lessThan": "5.1", "status": "unaffected", "versionType": "semver"},
        {"version": "6.6.94", "lessThanOrEqual": "6.6.*", "status": "unaffected", "versionType": "semver"},
        {"version": "6.16", "lessThanOrEqual": "*", "status": "unaffected", "versionType": "original_commit_for_fix"}]}]  # fmt: skip
    assert kernel_status("6.6.93-generic", ranges) == "affected"
    assert kernel_status("6.6.94", ranges) == "unaffected"
    assert kernel_status("6.12.5", ranges) == "affected"
    assert kernel_status("6.18.1-microsoft-standard-WSL2", ranges) == "unaffected"
    assert kernel_status("4.19.0", ranges) == "unaffected"
    assert kernel_status("6.6.1", [{"versions": [{"version": "abc", "versionType": "git"}]}]) is None


# --- reading public records


def test_client_only_contacts_listed_hosts():
    for url in (
        "http://api.osv.dev/x",
        "https://evil.test/",
        "https://api.osv.dev.evil.test/",
        "https://api.osv.dev:8443/",
    ):
        with pytest.raises(SourceError):
            Client().fetch(url)


def test_an_open_range_of_the_projects_advisory_does_not_beat_the_reviewed_one():
    # Seen on a real advisory: the project wrote ">=38.0.0" and the end only under "patched_versions".
    record = Record(CVE, cve=CVE)
    c = Collector(Fake({}))
    project = advisory(rng=">= 1.0.0")
    project["vulnerabilities"][0]["patched_versions"] = ">=1.2.0"
    c._github(record, project, "project advisory")
    component = next(iter(record.components.values()))
    component.settle()
    assert component.ranges == [[(">=", "1.0.0"), ("<", "1.2.0")]]
    c._github(record, advisory(rng=">= 1.0.0, < 1.1.5"), "GitHub advisory")
    component.ranges = component.ranges[1:]
    component.settle()
    assert component.ranges == [[(">=", "1.0.0"), ("<", "1.1.5")]]


def test_withdrawn_and_rejected_records_are_not_used():
    record = Collector(Fake({"cve_id": [advisory(withdrawn_at="2030-01-03")]})).collect(CVE)
    assert not record.components
    record = Collector(Fake({"cveawg": {"cveMetadata": {"state": "REJECTED"}}})).collect(CVE)
    assert record.rejected


def test_workaround_section():
    assert workaround_section("### Impact\nx\n### Workarounds\nSet A=1.\n```\n# not a heading\n```\n### References\ny") == (
        "Set A=1.\n```\n# not a heading\n```")  # fmt: skip
    assert workaround_section("## Workarounds\nNone.") is None
    assert workaround_section("no heading") is None


def test_malformed_public_data_is_reported_not_fatal():
    pages = {"cveawg": {"cveMetadata": [], "containers": {"cna": {"affected": "x", "descriptions": [1]}}},
             "osv.dev": {"id": 5, "affected": [{"package": None}, 3]}, "cve_id": {"message": "?"}, "ubuntu.com": [1]}  # fmt: skip
    assert Collector(Fake(pages)).collect(CVE).components == {}


# --- finding copies


def test_inventory_finds_nested_scoped_and_python_copies(tmp_path):
    install_npm(tmp_path / "app", "demo", "1.0.0")
    install_npm(tmp_path / "app/node_modules/other", "demo", "1.1.0")
    install_npm(tmp_path / "app", "@s/demo", "1.0.0")
    site = tmp_path / "env/lib/python3.12/site-packages"
    (site / "Demo_Pkg-2.0.dist-info").mkdir(parents=True)
    found = machine.inventory([str(tmp_path)])
    assert sorted(c.path.removeprefix(str(tmp_path)) for c in found.copies["npm", "demo"]) == [
        "/app/node_modules/demo", "/app/node_modules/other/node_modules/demo"]  # fmt: skip
    assert found.copies["npm", "demo"][1].root == str(tmp_path / "app")
    assert len(found.copies["npm", "@s/demo"]) == 1
    assert found.copies["pypi", "demo-pkg"][0].root == str(tmp_path / "env")


def test_an_alias_is_not_the_package(tmp_path):
    folder = install_npm(tmp_path, "demo", "1.0.0")
    (folder / "package.json").write_text('{"name": "something-else", "version": "1.0.0"}')
    record = Collector(Fake({"cve_id": [advisory()]})).collect(CVE)
    assert judge.judge(record, box(tmp_path)).verdict != judge.PRESENT


# --- verdicts


def check(root, *procs, rng=">= 1.0.0, < 1.2.0", **more):
    m = box(root, procs, **more)
    m.tracker = m.tracker or Tracker("now")
    return judge.judge(Collector(Fake({"cve_id": [advisory(rng=rng)]}), m.tracker).collect(CVE), m)


def test_present_running_and_reachable(tmp_path):
    install_npm(tmp_path, "demo", "1.1.0")
    report = check(tmp_path)
    assert report.verdict == judge.PRESENT and report.findings[0].fix.endswith("npm install demo@1.2.0")
    server = proc(["node", "server.js"], cwd=str(tmp_path), ports=[("0.0.0.0", 80)])
    report = check(tmp_path, server)
    assert report.verdict == judge.ACT and report.findings[0].network is True
    report = check(tmp_path, proc(["node", "server.js"], cwd=str(tmp_path), ports=[("127.0.0.1", 80)]))
    assert report.findings[0].network is False


def test_a_development_package_is_not_running_just_because_the_project_is(tmp_path):
    install_npm(tmp_path, "demo", "1.1.0", dev=True)
    assert check(tmp_path, proc(["node", "dist/index.js"], cwd=str(tmp_path))).verdict == judge.PRESENT
    started = proc(["node", str(tmp_path / "node_modules/.bin/demo")], cwd=str(tmp_path))
    assert check(tmp_path, started).verdict == judge.ACT


def test_fixed_and_absent(tmp_path):
    assert check(tmp_path).verdict == judge.ABSENT
    install_npm(tmp_path, "demo", "1.2.0")
    assert check(tmp_path).verdict == judge.FIXED


@pytest.mark.parametrize("version, rng", [("workspace:x", "< 2.0.0"), ("1.0.0", "everything")])
def test_what_cannot_be_compared_is_unknown_never_fixed(tmp_path, version, rng):
    install_npm(tmp_path, "demo", version)
    assert check(tmp_path, rng=rng).verdict == judge.UNKNOWN


def test_an_unfinished_search_is_unknown(tmp_path):
    m = box(tmp_path, tracker=Tracker("now"))
    m.inventory.complete = False
    record = Collector(Fake({"cve_id": [advisory()]})).collect(CVE)
    assert judge.judge(record, m).verdict == judge.UNKNOWN


def test_products_it_cannot_look_for_are_unknown():
    page = {"cveMetadata": {}, "containers": {"cna": {"affected": [{"vendor": "Acme", "product": "Firewall"}],
                                                      "descriptions": [{"lang": "en", "value": "x"}]}}}  # fmt: skip
    report = judge.judge(Collector(Fake({"cveawg": page})).collect(CVE), box(tracker=Tracker("now")))
    assert report.verdict == judge.UNKNOWN and "Acme Firewall" in report.gaps[0]


def package(version="1.0-1"):
    return {"demo": [machine.Installed("demo", version, ["demo"])]}


@pytest.fixture
def no_dpkg(monkeypatch):
    monkeypatch.setattr(machine, "programs", lambda names: {"/usr/sbin/demo", "/usr/lib/libdemo.so.1"})
    monkeypatch.setattr(machine, "run", lambda *a: None)


def ubuntu(status, *procs, version="1.0-1", known=None, upgrades=None):
    t = tracker({CVE: status}, known or version)
    m = box(None, procs, packages=package(version), tracker=t, upgrades=upgrades or {})
    return judge.judge(Collector(Fake({}), t).collect(CVE), m)


def test_ubuntu_states(no_dpkg):
    fixed = {"status": "fixed", "source_fixed_version": "1.0-2"}
    assert ubuntu(fixed).verdict == judge.PRESENT
    assert ubuntu(fixed, version="1.0-2").verdict == judge.FIXED
    assert ubuntu({"status": "not-vulnerable"}).verdict == judge.FIXED
    assert ubuntu({"status": "vulnerable"}, proc(["/usr/sbin/demo"], exe="/usr/sbin/demo")).verdict == judge.ACT
    library = proc(["x"], exe="/usr/bin/x", libraries={"/usr/lib/libdemo.so.1"})
    assert ubuntu({"status": "vulnerable"}, library).verdict == judge.ACT


def test_a_build_from_elsewhere_is_unknown_even_if_its_number_is_higher(no_dpkg):
    # nginx.org's 1.27 is "newer" than Ubuntu's fixed 1.24, but Ubuntu's fix is not in it.
    status = {"status": "fixed", "source_fixed_version": "1.0-2"}
    assert ubuntu(status, version="9.0-1~vendor", known="1.0-1").verdict == judge.UNKNOWN


def test_old_processes_after_the_fix_need_a_restart(no_dpkg):
    status = {"status": "fixed", "source_fixed_version": "1.0-2"}
    server = proc(["/usr/sbin/demo"], exe="/usr/sbin/demo", started=100.0)
    log = {"demo": [(200.0, "1.0-1", "1.0-2")]}
    assert ubuntu(status, server, version="1.0-2", upgrades=log).verdict == judge.RESTART
    later = {"demo": [(50.0, "1.0-1", "1.0-2"), (200.0, "1.0-2", "1.0-3")]}  # the later upgrade did not bring the fix
    assert ubuntu(status, server, version="1.0-3", upgrades=later).verdict == judge.FIXED


def test_a_running_kernel_that_is_not_ubuntus_is_not_judged_by_header_packages(no_dpkg):
    # `pro fix` said "resolved" on WSL because of kernel headers; the kernel itself came from Microsoft.
    t = tracker({CVE: {"status": "fixed", "source_fixed_version": "6.8-1"}}, "6.8-2", source="linux")
    headers = {"linux": [machine.Installed("linux", "6.8-2", ["linux-libc-dev:amd64", "linux-headers-6.8"])]}
    m = box(None, packages=headers, tracker=t, kernel="6.6.1-microsoft-standard-WSL2")
    report = judge.judge(Collector(Fake({}), t).collect(CVE), m)
    assert report.verdict == judge.UNKNOWN and report.findings[0].kind == "kernel"


def test_missing_ubuntu_data_is_unknown():
    report = judge.judge(Collector(Fake({"cve_id": [advisory()]})).collect(CVE), box(packages=package()))
    assert report.verdict == judge.UNKNOWN


def test_page_statuses():
    page = {"packages": [{"name": "a", "statuses": [{"release_codename": "noble", "status": "needs-triage"}]},
                         {"name": "b", "statuses": [{"release_codename": "noble", "status": "DNE"}]}]}  # fmt: skip
    assert from_page(page, "noble") == {"a": Status("undecided")}


def test_tracker_reads_the_file_and_rejects_garbage():
    data = {"published_at": "x", "packages": {}, "security_issues": {"cves": {}}}
    assert Tracker.load(Fake({"noble": lzma.compress(json.dumps(data).encode())}), "noble").packages == {}
    with pytest.raises(SourceError):
        Tracker.load(Fake({"noble": b"garbage"}), "noble")


# --- the unattended scan


def test_scan_reports_only_what_is_installed_and_sends_no_names(tmp_path, no_dpkg, monkeypatch):
    monkeypatch.setattr(machine, "foreign_updates", lambda: [])
    install_npm(tmp_path, "demo", "1.1.0")
    install_npm(tmp_path, "secret-internal-package", "1.0.0")
    t = tracker({CVE: {"status": "vulnerable"}, "CVE-2001-0001": {"status": "vulnerable"}})
    t.cves["CVE-2001-0001"]["published_at"] = "2001-01-01"
    m = box(tmp_path, packages=package(), tracker=t)
    client = Fake({"ecosystem=npm": [advisory(), advisory(name="absent", ghsa_id="GHSA-5555-3333-4444")],
                   "ecosystem=pip": [], "known_exploited": {"vulnerabilities": []}})  # fmt: skip
    result = scan.scan(client, m, 7, dt.date(2030, 1, 3))
    assert {(h.finding.what, h.finding.kind) for h in result.hits} == {("demo", "npm"), ("demo", "ubuntu")}
    assert result.older_unfixed == 1
    assert not any("secret-internal" in u or "demo" in u for u in client.log)


def test_scan_says_when_a_list_could_not_be_read(monkeypatch):
    monkeypatch.setattr(machine, "foreign_updates", lambda: [])
    result = scan.scan(Fake({"": SourceError("down")}), box(tracker=Tracker("now")), 7, dt.date(2030, 1, 3))
    assert len(result.gaps) >= 3


def test_only_new(tmp_path):
    f = judge.Finding("demo", "/x", "1", "vulnerable")
    hit = scan.Hit([CVE], "t", "high", "2030-01-02", None, f)
    path = tmp_path / "s/seen.json"
    assert scan.only_new([hit], True, path) == [hit]
    assert scan.only_new([hit], True, path) == []
    f.running = f.network = True  # it became urgent: say so again, but only once
    assert scan.only_new([hit], True, path) == [hit]
    f.running = False
    assert scan.only_new([hit], True, path) == []
    assert scan.only_new([], False, path) == []  # a source was down: nothing is forgotten
    assert scan.only_new([hit], True, path) == []
    assert scan.only_new([], True, path) == [] and scan.only_new([hit], True, path) == [hit]


# --- CVE records that the package databases do not have yet


def cve_record(repo="acme/demo", versions=({"version": "1.0.0", "lessThan": "1.2.0", "status": "affected"},), **more):
    return {"references": [f"https://github.com/{repo}/security/advisories/GHSA-2222-3333-4444"],
            "affected": [{"vendor": "acme", "product": "Demo", "versions": list(versions)} | more]}  # fmt: skip


def relation(tmp_path, record, repository):
    folder = install_npm(tmp_path, "demo", "1.1.0")
    (folder / "package.json").write_text(json.dumps({"name": "demo", "version": "1.1.0", "repository": repository}))
    inventory = machine.inventory([str(tmp_path)])
    return [r for _, _, r in fresh.match(record, fresh.by_name(inventory), inventory)]


@pytest.mark.parametrize("repository, expected", [
    ({"url": "git+https://github.com/Acme/demo.git"}, "confirmed"), ("acme/demo", "confirmed"), ("github:acme/demo", "confirmed"),
    ("other/demo", "other"), ("acme/demo-js", "possible"), (None, "possible")])  # fmt: skip
def test_a_shared_name_needs_the_same_repository(tmp_path, repository, expected):
    assert relation(tmp_path, cve_record(), repository) == [expected]


def test_a_registry_named_by_the_record_decides(tmp_path):
    assert relation(tmp_path, cve_record(collectionURL="https://wordpress.org/plugins"), None) == []


def test_check_uses_the_cve_record_when_no_package_database_knows_the_cve(tmp_path):
    folder = install_npm(tmp_path, "demo", "1.1.0")
    raw = cve_record()
    page = {"cveMetadata": {}, "containers": {"cna": {"affected": raw["affected"], "references": [
        {"url": u} for u in raw["references"]], "descriptions": [{"lang": "en", "value": "x"}]}}}  # fmt: skip
    m = box(tmp_path, tracker=Tracker("now"))
    record = Collector(Fake({"cveawg": page})).collect(CVE)
    assert judge.judge(record, m).verdict == judge.UNKNOWN  # same name, nothing else
    (folder / "package.json").write_text('{"name": "demo", "version": "1.1.0", "repository": "acme/demo"}')
    report = judge.judge(record, box(tmp_path, tracker=Tracker("now")))
    assert report.verdict == judge.PRESENT and report.findings[0].fix.endswith("demo@1.2.0")


def test_ranges_of_cve_records():
    assert fresh.ranges({"versions": [{"version": ">= 1.0, < 2.0"}]}) == ([[(">=", "1.0"), ("<", "2.0")]], True)
    assert fresh.ranges({"versions": [{"version": "0", "lessThanOrEqual": "2.0"}]}) == ([[("<=", "2.0")]], True)
    assert fresh.ranges({"versions": [{"version": "3.1", "status": "unaffected"}]}) == ([], False)
    assert fresh.ranges({"versions": [{"version": "abc", "versionType": "git"}]}) == ([], False)
    assert fresh.ranges({"versions": [{"version": "n/a"}], "defaultStatus": "affected"}) == ([], False)


def test_daily_file(tmp_path):
    def item(ident, published):
        return json.dumps(
            {
                "cveMetadata": {"cveId": ident, "state": "PUBLISHED", "datePublished": published},
                "containers": {"cna": cve_record() | {"references": ["broken", {"url": "u"}]}},
            }
        )

    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as z:
        z.writestr("deltaCves/CVE-2030-1111.json", item(CVE, "2030-01-02T01:00:00Z"))
        z.writestr("deltaCves/CVE-2020-1111.json", item("CVE-2020-1111", "2020-01-02T01:00:00Z"))
        z.writestr("deltaCves/CVE-2030-2222.json", "{broken")
    client = Fake({"2030-01-02_delta": raw.getvalue()})
    client.cache = tmp_path
    assert [(r["id"], r["references"]) for r in fresh.day(client, dt.date(2030, 1, 2))] == [(CVE, ["u"])]
    assert fresh.day(Fake({}), dt.date(2030, 1, 3)) is None
    with pytest.raises(SourceError):
        fresh.day(Fake({"2030-01-04": b"no zip"}), dt.date(2030, 1, 4))


# --- a normal Ubuntu kernel (the development machine runs WSL)


def kernels():
    return {"linux": [machine.Installed("linux", "1.0-1", ["linux-modules-6.8.0-1-generic", "linux-image-6.8.0-1-generic"]),
                      machine.Installed("linux", "1.0-0", ["linux-modules-6.8.0-0-generic"])]}  # fmt: skip


def test_scan_judges_the_running_kernel_only(monkeypatch, no_dpkg):
    monkeypatch.setattr(machine, "foreign_updates", lambda: [])
    t = tracker({CVE: {"status": "fixed", "source_fixed_version": "1.0-2"}}, source="linux")
    t.packages["linux"]["source_versions"]["1.0-0"] = {}
    m = box(None, packages=kernels(), tracker=t, kernel="6.8.0-1-generic")
    result = scan.scan(Fake({"advisories": []}), m, 7, dt.date(2030, 1, 3))
    assert [(h.finding.kind, h.finding.running, h.finding.version) for h in result.hits] == [("kernel", True, "1.0-1")]
    assert "reboot" in result.hits[0].finding.fix and any("not running" in n for n in result.notes)
    record = Collector(Fake({}), t).collect(CVE)
    assert [f.verdict for f in judge.judge(record, m).findings] == [judge.ACT]


def test_osvs_kernel_entry_is_not_something_unchecked(no_dpkg):
    t = tracker({CVE: {"status": "fixed", "source_fixed_version": "1.0-1"}}, source="linux")
    osv = {"id": CVE, "affected": [{"package": {"ecosystem": "Linux", "name": "Kernel"}, "ranges": []}]}
    m = box(None, packages=kernels(), tracker=t, kernel="6.8.0-1-generic")
    assert judge.judge(Collector(Fake({"osv.dev": osv}), t).collect(CVE), m).verdict == judge.FIXED


def test_scan_names_packages_it_cannot_judge(monkeypatch, no_dpkg):
    monkeypatch.setattr(machine, "foreign_updates", lambda: [])
    m = box(None, packages=package("9-vendor"), tracker=tracker({CVE: {"status": "vulnerable"}}))
    result = scan.scan(Fake({"advisories": []}), m, 7, dt.date(2030, 1, 3))
    assert not result.hits and any("demo 9-vendor" in g for g in result.gaps)


# --- how to update a copy


@pytest.mark.parametrize("eco, root, inside, expected", [
    ("npm", "/usr/lib", "node_modules/demo", "npm install -g --prefix /usr demo@1.2.0"),
    ("npm", "/home/u/.nvm/versions/node/v24/lib", "node_modules/npm/node_modules/demo",
     "npm install -g --prefix /home/u/.nvm/versions/node/v24 npm@latest"),
    ("npm", "/home/u/.vscode-server/bin/x", "node_modules/demo", "update the program that owns ~/.vscode-server/bin"),
    ("pypi", "/home/u/.local/share/uv/tools/ruff", "x", "uv tool upgrade ruff"),
    ("pypi", "/home/u/app; rm -rf x/.venv", "x", "python3 -m pip install 'demo>=1.2.0'"),
    ("npm", "/srv/a b", "node_modules/demo", "cd '/srv/a b' && npm install demo@1.2.0")])  # fmt: skip
def test_update_commands(eco, root, inside, expected):
    assert judge._how_to_update(machine.Copy(eco, "demo", f"{root}/{inside}", root, "1.0"), "1.2.0").startswith(
        expected
    )


# --- advice written by an AI


MEASURE = {"text": "Bind to localhost", "side_effects": "none", "undo": "remove it", "confirm": "ss -tln"}


def test_only_word_for_word_quotes_count_as_published():
    record = Record(
        CVE, texts=[Text("GitHub advisory", "", "Only apps that **expose** the `server` to the network are hit.")]
    )
    quoted = MEASURE | {"quote": "apps that expose the server to the network"}
    _, measures = advise.review({"measures": [MEASURE, quoted]}, record)
    assert [m.label.split()[0] for m in measures] == ["published", "AI"]
    with pytest.raises(advise.BadAdvice, match="not in any source"):
        advise.review({"measures": [MEASURE | {"quote": "disable the server completely and forever"}]}, record)


def test_advice_needs_a_way_back_and_evidence():
    with pytest.raises(advise.BadAdvice, match="undo"):
        advise.review({"measures": [{"text": "x", "side_effects": "a", "confirm": "b"}]}, Record(CVE))
    with pytest.raises(advise.BadAdvice, match="needs evidence"):
        advise.review({"conditions": [{"text": "x", "met": "no"}]}, Record(CVE))


# --- output


def test_one_fix_line_must_cover_every_cve_in_it(capsys):
    # Seen on real data: four CVEs of one package, the first fixed in 1.11.0, another only in 1.11.2.
    def hit(cve, target):
        return scan.Hit([cve], "t", "high", "", None, judge.Finding("demo", "/x", "1.9.0", "vulnerable", kind="npm", target=target,
                                                                     fix=target and f"install {target}"))  # fmt: skip

    cli._block([hit("CVE-1", "1.9.2"), hit("CVE-2", "1.10.0"), hit("CVE-3", "1.9.9"), hit("CVE-4", "")])
    out = capsys.readouterr().out
    assert "fix: install 1.10.0" in out and "does not fix CVE-4" in out


def test_public_text_cannot_control_the_terminal():
    assert cli.clean("a\x1b[2Jb\u202ec\r\nd") == "a [2Jb c \nd"


def test_schedule_is_only_shown_by_default(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(schedule, "folder", lambda: tmp_path)
    assert cli.main(["schedule", "--at", "08:30"]) == 0
    assert "OnCalendar=*-*-* 08:30:00" in capsys.readouterr().out and not list(tmp_path.iterdir())
    with pytest.raises(ValueError):
        schedule.units("8:30; rm")
    assert Component("npm", "x").ranges == []
