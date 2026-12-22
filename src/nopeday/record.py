"""Collects what public sources say about one vulnerability."""

from __future__ import annotations

import dataclasses
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

from .net import Client, SourceError
from .ubuntu import Tracker
from .versions import BadVersion, Constraint, is_empty, parse_range

ID = re.compile(r"CVE-\d{4}-\d{4,19}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", re.IGNORECASE)
ECOSYSTEMS = {"npm": "npm", "wordpress": "wordpress", "pypi": "pypi", "pip": "pypi", "composer": "composer", "packagist": "composer",
              "maven": "maven", "rubygems": "rubygems", "bitnami": "runtime"}  # fmt: skip
RUNTIMES = {"python": ("python", "cpython"), "node": ("node", "node.js", "nodejs"), "php": ("php",)}
ON_DISK = frozenset({*ECOSYSTEMS.values(), "wordpress"})  # what machine.inventory can find
_REPO_ADVISORY = re.compile(
    r"https://github\.com/([A-Za-z0-9-]+/[\w.-]+)/security/advisories/(GHSA(?:-[0-9a-z]{4}){3})"
)
_HEADING = re.compile(r"^\s*(?:#{1,6}\s*|\*\*)\s*(?:work\s*-?\s*arounds?|mitigations?)\b.*$", re.IGNORECASE)


@dataclass
class Component:
    ecosystem: str  # npm, pypi, or the source's own name when this tool cannot look for it
    name: str
    ranges: list[list[Constraint]] = field(default_factory=list)
    exact: set[str] = field(default_factory=set)
    sources: set[str] = field(default_factory=set)
    unreadable: bool = False  # a range could not be understood
    unreviewed: list[list[Constraint]] = field(default_factory=list)  # typed by the project, used only alone
    unclear: bool = False  # one of those could not be understood

    def settle(self) -> None:
        """A reviewed range beats the free text of the project's advisory; that one counts only on its own."""
        if (self.unreviewed or self.unclear) and not (self.ranges or self.exact):
            self.ranges, self.unreadable = self.unreviewed, self.unreadable or self.unclear


@dataclass
class Text:
    source: str
    url: str
    text: str


@dataclass
class Record:
    id: str
    cve: str | None = None
    title: str = ""
    severity: str = ""
    published: str = ""
    exploited_since: str | None = None
    components: dict[tuple[str, str], Component] = field(default_factory=dict)
    ubuntu: dict[str, Any] | None = None
    kernel: list[dict] = field(default_factory=list)
    kernel_official: bool = False
    products: list[str] = field(default_factory=list)
    bare_products: list[str] = field(default_factory=list)  # without the vendor
    raw: dict[str, Any] = field(default_factory=dict)  # what fresh.match needs of the CVE record
    texts: list[Text] = field(default_factory=list)
    stopgaps: list[Text] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    silent: set[str] = field(default_factory=set)  # hosts that gave no answer
    rejected: bool = False
    malicious: bool = False  # the package itself is the attack

    @property
    def found(self) -> bool:
        return bool(self.texts or self.components or self.ubuntu)


def spelled(ident: str) -> str:
    """The way the sources write an ID."""
    return ident.upper() if ident.upper().startswith("CVE") else "GHSA" + ident[4:].lower()


def norm(ecosystem: str, name: str) -> str:
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower() if ecosystem == "composer" else name


_TYPES = {"npm": "npm", "pypi": "pypi", "composer": "composer", "maven": "maven", "gem": "rubygems",
          "wordpress-plugin": "wordpress", "wordpress-theme": "wordpress"}  # fmt: skip
_PLACES = ("github", "gitlab", "bitbucket", "generic", "software-id", "oci", "")  # they do not name a registry


def address(product: dict[str, Any]) -> tuple[str, str] | None:
    """What "packageURL" says: pkg:npm/%40scope/name. ("", "") for a registry nopeday does not read; None: nothing."""
    m = re.match(r"pkg:([\w.+-]*)/+([^?#]+)", str(product.get("packageURL") or ""))
    if not m or m[1].lower() in _PLACES:
        return None
    ecosystem, name = _TYPES.get(m[1].lower(), ""), unquote(re.sub(r"(?<=[^/])@[^/]*$", "", m[2].strip("/")))
    if ecosystem == "maven":
        return ecosystem, name.replace("/", ":")
    if ecosystem == "wordpress":
        return ecosystem, m[1].lower().removeprefix("wordpress-") + "/" + name.split("/")[-1].lower()
    return (ecosystem, norm(ecosystem, name)) if ecosystem else ("", "")


def runtime(product: dict[str, Any]) -> str:
    """Python, Node.js or PHP itself, when a CVE record of their own projects names it; "" for anything else."""
    vendor, name = (str(product.get(k) or "").strip().lower() for k in ("vendor", "product"))
    if vendor in ("nodejs", "node.js", "openjs foundation") and name in ("node", "nodejs", "node.js"):
        return "node"
    if vendor in ("php group", "the php group", "php") and name == "php":
        return "php"
    return "python" if vendor == "python software foundation" and name in ("cpython", "python") else ""


def ranges(product: dict[str, Any]) -> tuple[list[list[Constraint]], bool]:
    """(affected ranges, whether every entry could be read)."""
    out: list[list[Constraint]] = []
    clear = True
    versions = _list(product.get("versions"))
    for v in versions:
        if v.get("status", "affected") != "affected":
            continue
        start = str(v.get("version") or "").strip()
        end = next(
            ((op, str(v[k]).strip()) for k, op in (("lessThan", "<"), ("lessThanOrEqual", "<=")) if v.get(k)), None
        )
        try:
            if re.search(r"[<>=]", start):
                out.append(parse_range(start))
            elif v.get("versionType") == "git" or start.lower() in ("n/a", "unspecified", "") and not end:
                clear = False
            else:
                low = [] if start in ("0", "*", "", "n/a", "unspecified") else [(">=" if end else "=", start)]
                high = [end] if end and end[1] != "*" else []
                if end and end[0] == "<" and end[1].lstrip("vV") == start.lstrip("vV"):
                    low = []  # "version 5.4.13, less than 5.4.13" is how some, such as Chrome, say "before 5.4.13"
                if is_empty([*low, *high]):
                    raise BadVersion(start)
                out.append([*low, *high])
        except BadVersion:
            clear = False
    if product.get("defaultStatus") == "affected":
        # Everything is affected except what is listed. "From 2.0 on it is fixed" can be read; more than that is not tried.
        safe = [v for v in versions if v.get("status") == "unaffected"]
        start = str(safe[0].get("version") or "") if len(safe) == 1 else ""
        if start[:1].isdigit() and "*" in (safe[0].get("lessThan"), safe[0].get("lessThanOrEqual")):
            out.append([("<", start)])
        else:
            clear = False
    return out, clear and bool(out)


def _list(value: Any) -> list[Any]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def workaround_section(markdown: str) -> str | None:
    """The text under a "Workarounds" or "Mitigation" heading, unless it only says there is none."""
    lines = markdown.replace("\r\n", "\n").split("\n")
    for i, line in enumerate(lines):
        if not _HEADING.match(line):
            continue
        body: list[str] = []
        fenced = False
        for after in lines[i + 1 :]:
            if after.lstrip().startswith("```"):
                fenced = not fenced
            if not fenced and re.match(r"\s*#{1,6}\s|\s*\*\*[^*]+\*\*:?\s*$", after):
                break
            body.append(after)
        text = "\n".join(body).strip()
        none = re.match(r"(?:there (?:is|are) )?(?:no|none|n/?a|not available)\b", text, re.IGNORECASE)
        if text and not (none and len(text) < 200):
            return text[:4000]
    return None


def _own_ranges(record: Record, component: Component) -> list[list[Constraint]]:
    """The versions the CVE record itself gives for this package."""
    products = record.raw.get("affected") or []
    last = re.split(r"[/:]", component.name)[-1].lower()
    out: list[list[Constraint]] = []
    for product in products:
        labels = {str(product.get(k) or "").lower() for k in ("packageName", "product")}
        named = address(product)
        fits = {component.name.lower(), last} & (labels | {norm("pypi", x) for x in labels}) or len(products) == 1
        if named == (component.ecosystem, component.name) if named else fits:
            spans, clear = ranges(product)
            if not clear:
                return []
            out += spans  # one product can be listed several times, once for each series
    return out


class Collector:
    def __init__(self, client: Client, tracker: Tracker | None = None) -> None:
        self.client = client
        self.tracker = tracker

    def _get(self, record: Record, url: str) -> Any | None:
        try:
            return self.client.get(url)
        except SourceError as exc:
            record.errors.append(str(exc))
            record.silent.add(url.split("/")[2])
            return None

    def _component(self, record: Record, ecosystem: str, name: str, source: str) -> Component:
        eco = ECOSYSTEMS.get(ecosystem.lower(), ecosystem)
        key = (eco, norm(eco, name))
        comp = record.components.setdefault(key, Component(*key))
        comp.sources.add(source)
        return comp

    def _github(self, record: Record, advisory: dict, source: str) -> None:
        if advisory.get("withdrawn_at") or advisory.get("state") in ("closed", "draft", "triage"):
            return
        url = str(advisory.get("html_url") or "")
        text = str(advisory.get("description") or "")
        record.title = record.title or str(advisory.get("summary") or "")
        record.severity = record.severity or str(advisory.get("severity") or "")
        record.texts.append(Text(source, url, text))
        if section := workaround_section(text):
            record.stopgaps.append(Text(source, url, section))
        for v in _list(advisory.get("vulnerabilities")):
            package = v.get("package") if isinstance(v.get("package"), dict) else {}
            if not package.get("name"):
                continue
            comp = self._component(record, str(package.get("ecosystem") or "other"), str(package["name"]), source)
            text = str(v.get("vulnerable_version_range") or "")
            reviewed = source != "project advisory"
            try:
                constraints = parse_range(text)
                patched = str(v.get("patched_versions") or "").strip().removeprefix(">=").strip()
                if not any(op in ("<", "<=", "=") for op, _ in constraints) and re.fullmatch(r"v?\d[\w.+-]*", patched):
                    constraints.append(("<", patched))  # projects often give the end only in the other field
                (comp.ranges if reviewed else comp.unreviewed).append(constraints)
            except BadVersion:
                comp.unreadable |= reviewed
                comp.unclear |= not reviewed

    def _osv(self, record: Record, data: dict) -> None:
        if data.get("withdrawn"):
            return
        ident = str(data.get("id") or "OSV")
        record.malicious |= ident.startswith("MAL-")
        for affected in _list(data.get("affected")):
            package = affected.get("package") if isinstance(affected.get("package"), dict) else {}
            eco, name = str(package.get("ecosystem") or ""), str(package.get("name") or "")
            if eco.startswith("WordPress"):
                kind = eco.partition(":")[2].lower()
                eco, name = "wordpress", f"{kind}/{name}" if kind in ("plugin", "theme") else "core"
            if eco == "Bitnami" and name not in RUNTIMES:
                continue
            if not name or ":" in eco or eco in ("Debian", "Ubuntu", "GIT"):
                continue  # distributions are read from their own tracker
            comp = self._component(record, eco, name, ident)
            for r in _list(affected.get("ranges")):
                if r.get("type") not in ("SEMVER", "ECOSYSTEM"):
                    continue
                current: list[Constraint] | None = None
                for event in _list(r.get("events")):
                    if "introduced" in event:
                        if current is not None:
                            comp.ranges.append(current)
                        start = str(event["introduced"])
                        current = [] if start == "0" else [(">=", start)]
                    elif current is not None and ("fixed" in event or "last_affected" in event):
                        op, key = ("<", "fixed") if "fixed" in event else ("<=", "last_affected")
                        span = [*current, (op, str(event[key]))]
                        if is_empty(span):
                            comp.unreadable = True
                        comp.ranges.append(span)
                        current = None
                if current is not None:
                    comp.ranges.append(current)
            if isinstance(affected.get("versions"), list):
                comp.exact |= {str(v) for v in affected["versions"]}

    def _alias(self, record: Record, data: dict) -> None:
        """
        One advisory can cover several CVEs that were fixed in different versions. Its range is then the range
        of all of them together, so the CVE's own record decides, if it can be read.
        """
        names = {str(a) for a in data.get("aliases") or [] if str(a).startswith("CVE-")}
        if not record.cve or names <= {record.cve}:
            self._osv(record, data)
            return
        shared = Record(record.id)
        self._osv(shared, data)
        for key, component in shared.components.items():
            own = _own_ranges(record, component)
            if own:
                component.ranges, component.exact = own, set()
            record.components.setdefault(key, component)

    def _cve(self, record: Record, data: dict) -> None:
        meta = data.get("cveMetadata") if isinstance(data.get("cveMetadata"), dict) else {}
        if meta.get("state") == "REJECTED":
            record.rejected = True
            return
        containers = data.get("containers") if isinstance(data.get("containers"), dict) else {}
        cna = containers.get("cna") if isinstance(containers.get("cna"), dict) else {}
        url = f"https://www.cve.org/CVERecord?id={record.cve}"
        record.published = str(meta.get("datePublished") or "")[:10]
        record.title = str(cna.get("title") or "") or record.title
        english = [str(d.get("value") or "") for d in _list(cna.get("descriptions"))
                   if str(d.get("lang") or "").startswith("en")]  # fmt: skip
        record.texts.append(Text("CVE record", url, "\n".join(english)))
        for w in _list(cna.get("workarounds")):
            if str(w.get("lang") or "en").startswith("en") and w.get("value"):
                record.stopgaps.append(Text("CVE record", url, str(w["value"])[:4000]))
        for product in _list(cna.get("affected")):
            vendor, name = str(product.get("vendor") or ""), str(product.get("product") or "")
            label = name if vendor.lower() in ("", "n/a", name.lower()) else f"{vendor} {name}"
            if name and name not in record.bare_products:
                record.bare_products.append(name)
            if label and label not in record.products:
                record.products.append(label)
            if vendor.lower() in ("linux", "kernel.org") and name.lower() in (
                "linux",
                "kernel",
                "linux kernel",
            ):
                record.kernel.append(product)
                record.kernel_official = meta.get("assignerShortName") == "Linux"
        record.raw = {"references": [str(r.get("url") or "") for r in _list(cna.get("references"))],
                      "affected": _list(cna.get("affected"))}  # fmt: skip
        for ref in _list(cna.get("references")):
            if m := _REPO_ADVISORY.match(str(ref.get("url") or "")):
                # The project's own advisory is often public weeks before the global database has it.
                found = self._get(record, f"https://api.github.com/repos/{m[1]}/security-advisories/{m[2]}")
                if isinstance(found, dict):
                    self._github(record, found, "project advisory")

    def _plugins(self, record: Record) -> None:
        """OSV has WordPress plugins since 2022 only. Older CVE records at least link to the plugin."""
        places = (r"https?://(?:[\w-]+\.)?wordpress\.org/(plugin|theme)s/([\w-]+)",
                  r"https?://(plugin|theme)s\.trac\.wordpress\.org/(?:browser|changeset/\d+)/([\w-]+)")  # fmt: skip
        found = [m for url in record.raw.get("references") or [] for p in places if (m := re.match(p, url))]
        names = {f"{m[1]}/{m[2]}" for m in found} - {name for eco, name in record.components if eco == "wordpress"}
        products = record.raw.get("affected") or []
        spans, clear = ranges(products[0]) if len(products) == 1 and len(names) == 1 else ([], False)
        for name in names:
            component = self._component(record, "wordpress", name, "CVE record")
            component.ranges, component.unreadable = (spans, False) if clear else ([], True)

    def _runtimes(self, record: Record) -> None:
        """
        New vulnerabilities in Python, Node.js and PHP themselves. Bitnami, whose lists are used for them, is days
        behind; until then the projects' own CVE records count, and what GitHub lists as the npm package "node".
        """
        listed = {name for eco, name in record.components if eco == "runtime"}
        for product in record.raw.get("affected") or []:
            name = runtime(product)
            if name and name not in listed:
                spans, clear = ranges(product)
                component = self._component(record, "runtime", name, "CVE record")
                component.ranges += spans
                component.unreadable |= not clear
        products = record.raw.get("affected") or []
        if products and all(
            map(runtime, products)
        ):  # the project's advisory names a part of it, such as "ext-standard"
            for key in [k for k in record.components if k[0] == "other"]:
                del record.components[key]
        npm = record.components.get(("npm", "node"))
        if npm and ("runtime", "node") not in record.components:
            record.components["runtime", "node"] = dataclasses.replace(npm, ecosystem="runtime")

    def _ubuntu(self, record: Record, data: dict) -> None:
        record.ubuntu = data
        url = f"https://ubuntu.com/security/{record.cve}"
        notes = [str(n.get("note") or "") for n in _list(data.get("notes"))]
        parts = [str(data.get("ubuntu_description") or ""), str(data.get("description") or ""), *notes]
        record.texts.append(Text("Ubuntu", url, "\n\n".join(p.strip() for p in parts if p.strip())))
        if mitigation := str(data.get("mitigation") or "").strip():
            record.stopgaps.append(Text("Ubuntu", url, mitigation[:4000]))

    def collect(self, ident: str) -> Record:
        if not ID.fullmatch(ident):
            raise ValueError(f"{ident!r} is not a CVE or GHSA ID")
        ident = spelled(ident)
        record = Record(ident, cve=ident if ident.startswith("CVE") else None)
        if not record.cve:
            data = self._get(record, f"https://api.github.com/advisories/{ident}")
            if isinstance(data, dict):
                record.cve = str(data["cve_id"]) if ID.fullmatch(str(data.get("cve_id"))) else None
                self._github(record, data, "GitHub advisory")
        cve = record.cve
        urls = {"osv": f"https://api.osv.dev/v1/vulns/{cve or ident}",
                "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"}  # fmt: skip
        if cve:
            urls |= {"cve": f"https://cveawg.mitre.org/api/cve/{cve}",
                     "ubuntu": f"https://ubuntu.com/security/cves/{cve}.json"}  # fmt: skip
            if record.id == cve:
                urls["github"] = f"https://api.github.com/advisories?cve_id={cve}"
        got: dict[str, Any] = {}
        if cve and self.tracker and self.tracker.knows(cve):
            # Ubuntu's daily file has it all; its web pages often take a minute to answer.
            del urls["ubuntu"]
            info = self.tracker.cves[cve]
            got["ubuntu"] = {k: info.get(k) for k in ("description", "mitigation")}
            got["ubuntu"]["notes"] = [{"note": n} for n in info.get("notes") or [] if isinstance(n, str)]

        def load(name: str) -> None:
            try:
                got[name] = self.client.get(urls[name], timeout=10 if name == "ubuntu" else None)
            except SourceError as exc:
                record.errors.append(str(exc))
                record.silent.add(urls[name].split("/")[2])

        with ThreadPoolExecutor(len(urls)) as pool:
            list(pool.map(load, urls))
        for name, handler in (("cve", self._cve), ("ubuntu", self._ubuntu), ("osv", self._osv)):
            if isinstance(got.get(name), dict):
                try:
                    handler(record, got[name])
                except (KeyError, TypeError, ValueError, AttributeError) as exc:
                    record.errors.append(f"unexpected data from {name} ({type(exc).__name__})")
        for advisory in _list(got.get("github")):
            self._github(record, advisory, "GitHub advisory")
        aliases = (got.get("osv") or {}).get("aliases") if isinstance(got.get("osv"), dict) else None
        aliases = list(aliases) if isinstance(aliases, list) else []
        named = {p.lower() for p in record.bare_products}
        aliases += [f"BIT-{k}-{cve[4:]}" for k, words in RUNTIMES.items() if cve and named & set(words)]
        for alias in dict.fromkeys(aliases):
            if re.fullmatch(r"(?:GHSA|PYSEC|BIT-(?:python|node|php))-[\w-]{4,40}", str(alias)):
                data = self._get(record, f"https://api.osv.dev/v1/vulns/{alias}")
                if isinstance(data, dict):
                    self._alias(record, data)
        self._plugins(record)
        self._runtimes(record)
        for component in record.components.values():
            component.settle()
        kev = got.get("kev")
        for item in _list(kev.get("vulnerabilities")) if isinstance(kev, dict) else []:
            if cve and item.get("cveID") == cve:
                record.exploited_since = str(item.get("dateAdded") or "")[:10]
        seen: set[str] = set()
        record.stopgaps = [s for s in record.stopgaps
                           if not (" ".join(s.text.split()) in seen or seen.add(" ".join(s.text.split())))]  # fmt: skip
        return record
