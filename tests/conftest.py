import io
import json
import zipfile

import pytest

from nopeday import lang, machine, window
from nopeday.net import Client, SourceError


class Fake(Client):
    """Answers from a dict; everything else is a 404. An exception as a value is raised."""

    def __init__(self, pages, archives=None):
        super().__init__()
        self.pages = pages
        self.archives = archives or {}
        self.changes = {}  # ecosystem -> {ID: its new record, or None: gone, or an exception}, since the archive was made

    def fetch(self, url, ttl=0, timeout=None):
        self.log.append(url)
        if "/osv-vulnerabilities/" in url:
            return self.osv(*url.split("/osv-vulnerabilities/")[1].split("/"))
        page = next((v for k, v in self.pages.items() if k in url), None)
        if isinstance(page, Exception):
            raise page
        return page if isinstance(page, bytes) or page is None else json.dumps(page).encode()

    def osv(self, ecosystem, file):
        changes = self.changes.get(ecosystem, {})
        if file != "modified_id.csv":
            record = changes.get(file.removesuffix(".json"))
            if isinstance(record, Exception):
                raise record
            return record if isinstance(record, bytes) or record is None else json.dumps(record).encode()
        if ecosystem not in self.archives:
            raise SourceError("no list in this test")
        with zipfile.ZipFile(io.BytesIO(self.archives[ecosystem])) as z:
            times = {n.removesuffix(".json"): json.loads(z.read(n)).get("modified", "") for n in z.namelist() if n != "broken.json"}
        times |= {i: r.get("modified", "2030-01-02T00:00:00Z") if isinstance(r, dict) else "2030-01-02T00:00:00Z" for i, r in changes.items()}
        return "".join(f"{when},{i}\n" for i, when in times.items() if not (i in changes and changes[i] is None)).encode()

    def download(self, url, target, limit, timeout=60):
        self.log.append(url)
        raw = next((v for k, v in self.archives.items() if f"/{k}/" in url), None)
        if raw is None:
            raise SourceError("no archive in this test")
        target.write_bytes(raw)


@pytest.fixture(autouse=True)
def quiet_machine(monkeypatch, tmp_path_factory):
    """No test may depend on the computer it runs on."""
    lang.use("en")
    monkeypatch.setenv("NOPEDAY_LANG", "en")
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path_factory.mktemp("cache")))
    monkeypatch.setattr(machine, "foreign_updates", lambda distribution: [])
    monkeypatch.setattr(machine, "automatic_updates", lambda: True)
    monkeypatch.setattr(machine, "reboot_needed", lambda: False)
    monkeypatch.setattr(machine, "end_of_support", lambda system: None)
    monkeypatch.setattr(window, "browser", lambda: None)  # no test opens a real window on somebody's desktop
