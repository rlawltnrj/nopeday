"""
The only code that talks to the network. A request carries a vulnerability ID, a date, or the name of a
public file. It never says what is installed here.
"""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import http.client
import io
import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .lang import t

HOSTS = frozenset(
    {
        "cveawg.mitre.org",
        "api.osv.dev",
        "api.github.com",
        "ubuntu.com",
        "www.cisa.gov",
        "security-metadata.canonical.com",
        "github.com",
        "release-assets.githubusercontent.com",
        "security-tracker.debian.org",
        "secdb.alpinelinux.org",
        "api.wordpress.org",
        "storage.googleapis.com",
    }  # fmt: skip
)
MAX_BYTES = 60_000_000
MAX_PLAIN = 400_000_000  # after unpacking
TTL = 3600
OWN = f"{os.getpid()}-{secrets.token_hex(4)}"  # in the names of what is not finished yet, which nobody else may remove


class SourceError(Exception):
    """A source gave no usable answer. This is never the same as "nothing found"."""


def _allowed(url: str) -> bool:
    parts = urlsplit(url)
    if parts.hostname == "storage.googleapis.com" and not parts.path.startswith("/osv-vulnerabilities/"):
        return False  # everybody's files are on that host
    return parts.scheme == "https" and parts.hostname in HOSTS and parts.port in (None, 443)


def _dated(entry: Path) -> Path:
    """The source's own date of a kept file, to ask whether there is a newer one."""
    return entry.with_name(f"{entry.name}.since")


class _SameHosts(urllib.request.HTTPRedirectHandler):
    def __init__(self, log: list[str]) -> None:
        self.log = log

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        old, new = urlsplit(req.full_url).hostname, urlsplit(newurl).hostname
        release = (old, new) == ("github.com", "release-assets.githubusercontent.com")
        if not _allowed(newurl) or not (old == new or release):
            raise SourceError(f"{req.full_url} redirected somewhere unexpected")
        self.log.append(newurl.split("?")[0])  # what follows is a signature of the sender
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Client:
    def __init__(self, cache: Path | None = None, token: str | None = None, timeout: float = 20) -> None:
        base = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
        self.cache = cache or base / "nopeday"
        self.token = token
        self.timeout = timeout
        self.progress: Callable[[str], None] = lambda text: None  # shown to somebody who waits; "" when it is over
        self.received = 0  # bytes of the large files, for the same person
        self.outdated: dict[str, float] = {}  # list -> its time, if it is used although it could not be brought up to date
        self.log: list[str] = []
        self._opener = urllib.request.build_opener(_SameHosts(self.log))

    def fetch(self, url: str, ttl: float = TTL, timeout: float | None = None) -> bytes | None:
        """The body, or None when the source says there is no such record (404)."""
        if not _allowed(url):
            raise SourceError(f"refusing to contact {url}")
        entry = self.cache / hashlib.sha256(url.encode()).hexdigest()
        old, since = b"", ""
        try:
            if 0 <= time.time() - entry.stat().st_mtime < ttl:
                return entry.read_bytes()
            if ttl:
                old = entry.read_bytes()
                since, own = _dated(entry).read_text().split("\n")
                since = since if own == hashlib.sha256(old).hexdigest() else ""
        except (OSError, ValueError):
            since = ""
        self.log.append(url)
        host = urlsplit(url).hostname
        headers = {"User-Agent": "nopeday", "Accept-Encoding": "gzip"}
        if self.token and host == "api.github.com":
            headers["Authorization"] = f"Bearer {self.token}"
        if since:
            headers["If-Modified-Since"] = since
        try:
            request = urllib.request.Request(url, headers=headers)  # noqa: S310 (scheme checked above)
            with self._opener.open(request, timeout=timeout or self.timeout) as response:
                raw = response.read(MAX_BYTES + 1)
                expected, since = (str(response.headers.get(k) or "") for k in ("Content-Length", "Last-Modified"))
                if expected.isdigit() and len(raw) < min(int(expected), MAX_BYTES):
                    raise SourceError(f"{host} sent an incomplete file")
                if response.headers.get("Content-Encoding") == "gzip":
                    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as unpacked:
                        raw = unpacked.read(MAX_PLAIN + 1)
                    if len(raw) > MAX_PLAIN:
                        raise SourceError(f"{host} sent too much data")
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None  # not cached: a new CVE can appear any minute
            if exc.code == 304 and since:  # still the same
                with contextlib.suppress(OSError):
                    os.utime(entry)
                    os.utime(_dated(entry))
                return old
            if host == "api.github.com" and exc.code in (403, 429):  # 60 requests an hour without a token
                raise SourceError(
                    t("{host} answers no more requests for now; try again in an hour", host=host)
                ) from exc
            raise SourceError(f"{host} answered HTTP {exc.code}") from exc
        except (OSError, ValueError, EOFError, zlib.error, http.client.HTTPException) as exc:
            raise SourceError(f"{host}: {type(exc).__name__}") from exc
        if len(raw) > MAX_PLAIN:
            raise SourceError(f"{host} sent too much data")
        if ttl:
            self.keep(entry, raw)
            if re.fullmatch(r"[\w ,:+-]{20,40}", since, re.ASCII):  # last, and with a sum: it must never vouch for another file
                self.keep(_dated(entry), f"{since}\n{hashlib.sha256(raw).hexdigest()}".encode())
        return raw

    def download(self, url: str, target: Path, limit: int, timeout: float = 60) -> None:
        """A large file, written to disk piece by piece."""
        if not _allowed(url):
            raise SourceError(f"refusing to contact {url}")
        self.log.append(url)
        host, size = urlsplit(url).hostname, 0
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "nopeday"})  # noqa: S310
            with self._opener.open(request, timeout=timeout) as response, target.open("wb") as out:
                while piece := response.read(1 << 20):
                    size += len(piece)
                    self.received += len(piece)
                    if size > limit:
                        raise SourceError(f"{host} sent too much data")
                    out.write(piece)
                expected = response.headers.get("Content-Length")
        except urllib.error.HTTPError as exc:
            raise SourceError(f"{host} answered HTTP {exc.code}") from exc
        except (OSError, ValueError, http.client.HTTPException) as exc:
            raise SourceError(f"{host}: {type(exc).__name__}") from exc
        if expected and int(expected) != size:
            raise SourceError(f"{host} sent an incomplete file")

    def keep(self, entry: Path, raw: bytes) -> None:
        try:
            self.cache.mkdir(parents=True, exist_ok=True, mode=0o700)
            part = entry.with_name(f"{entry.name}.{OWN}.{threading.get_ident()}.part")
            part.write_bytes(raw)
            part.replace(entry)
        except OSError:
            pass

    def tidy(self, older_than: float = 100 * 86400) -> None:
        """Delete this program's own old cache files."""
        for path in self.cache.glob("*"):
            kept_long = re.fullmatch(r"cves-[\d-]{10}\.json|image-[0-9a-f-]+\.json|osv-\w+\.sqlite", path.name)
            if kept_long or re.fullmatch(r"[0-9a-f]{64}(\.since)?|.+\.part", path.name):
                try:
                    age = time.time() - path.stat().st_mtime
                    if age > (older_than if kept_long else 2 * 86400):
                        path.unlink()
                except OSError:
                    continue

    def get(self, url: str, ttl: float = TTL, timeout: float | None = None) -> Any | None:
        """The parsed JSON, or None for 404."""
        raw = self.fetch(url, ttl, timeout)
        try:
            return None if raw is None else json.loads(raw)
        except (ValueError, RecursionError) as exc:
            raise SourceError(f"{urlsplit(url).hostname} sent something that is not JSON") from exc
