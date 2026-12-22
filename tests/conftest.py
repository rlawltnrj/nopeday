import json

import pytest

from nopeday import lang, machine
from nopeday.net import Client, SourceError


class Fake(Client):
    """Answers from a dict; everything else is a 404. An exception as a value is raised."""

    def __init__(self, pages, archives=None):
        super().__init__()
        self.pages = pages
        self.archives = archives or {}

    def fetch(self, url, ttl=0, timeout=None):
        self.log.append(url)
        page = next((v for k, v in self.pages.items() if k in url), None)
        if isinstance(page, Exception):
            raise page
        return page if isinstance(page, bytes) or page is None else json.dumps(page).encode()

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
