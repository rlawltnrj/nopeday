"""Version comparison per ecosystem. Anything that cannot be compared raises BadVersion."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable
from functools import cmp_to_key

from packaging.version import InvalidVersion, Version

Constraint = tuple[str, str]  # (">=", "1.2.3")


class BadVersion(ValueError):
    pass


_SEMVER = re.compile(r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?")


def _semver(text: str) -> tuple[tuple[int, ...], list[str]]:
    m = _SEMVER.fullmatch(text.strip())
    if not m:
        raise BadVersion(text)
    return tuple(int(g or 0) for g in m.groups()[:3]), (m.group(4) or "").split(".") if m.group(4) else []


def cmp_semver(a: str, b: str) -> int:
    (na, pa), (nb, pb) = _semver(a), _semver(b)
    if na != nb:
        return 1 if na > nb else -1
    if pa == pb:
        return 0
    if not pa or not pb:
        return 1 if not pa else -1  # a release is newer than its pre-releases
    for x, y in zip(pa, pb, strict=False):
        if x == y:
            continue
        if x.isdigit() and y.isdigit():
            return 1 if int(x) > int(y) else -1
        if x.isdigit() != y.isdigit():
            return -1 if x.isdigit() else 1
        return 1 if x > y else -1
    return 1 if len(pa) > len(pb) else -1


def cmp_pep440(a: str, b: str) -> int:
    try:
        va, vb = Version(a), Version(b)
    except InvalidVersion as exc:
        raise BadVersion(str(exc)) from exc
    return (va > vb) - (va < vb)


def cmp_dpkg(a: str, b: str) -> int:
    for v in (a, b):
        if not re.fullmatch(r"(?:\d+:)?\d[A-Za-z0-9.+~:-]*", v):
            raise BadVersion(v)
    for op, value in (("lt", -1), ("gt", 1)):
        if subprocess.run(["dpkg", "--compare-versions", a, op, b], check=False).returncode == 0:
            return value
    return 0


COMPARE: dict[str, Callable[[str, str], int]] = {"npm": cmp_semver, "pypi": cmp_pep440, "ubuntu": cmp_dpkg}


def parse_range(text: str) -> list[Constraint]:
    """GitHub's notation: ">= 7.0.0, < 7.3.8"."""
    out: list[Constraint] = []
    for part in text.split(","):
        m = re.fullmatch(r"\s*(>=|<=|<|>|=)\s*(\S+)\s*", part)
        if not m:
            raise BadVersion(text)
        out.append((m.group(1), m.group(2)))
    return out


def satisfies(ecosystem: str, version: str, constraints: list[Constraint]) -> bool:
    compare = COMPARE[ecosystem]
    test = {
        ">=": lambda c: c >= 0, "<=": lambda c: c <= 0, ">": lambda c: c > 0,
        "<": lambda c: c < 0, "=": lambda c: c == 0,
    }  # fmt: skip
    compare(version, version)  # an unreadable installed version must not pass as "outside the range"
    return all(test[op](compare(version, bound)) for op, bound in constraints)


def lowest(ecosystem: str, versions: list[str]) -> str | None:
    return min(versions, key=cmp_to_key(COMPARE[ecosystem]), default=None)


def kernel_numbers(text: str) -> tuple[int, ...]:
    m = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", text)
    if not m:
        raise BadVersion(text)
    return tuple(int(g or 0) for g in m.groups())


def kernel_status(release: str, affected: list[dict]) -> str | None:
    """
    "affected" or "unaffected" for a kernel release by the ranges of a CVE record, following the CVE
    record format: the first matching entry decides, otherwise the default. None: no usable ranges.
    """
    now = kernel_numbers(release)
    answers = set()
    for product in affected:
        entries = [v for v in product.get("versions") or [] if v.get("versionType") != "git"]
        if not entries:
            continue
        status = product.get("defaultStatus", "unknown")
        for entry in entries:
            start = str(entry.get("version") or "")
            low = (0, 0, 0) if start in ("0", "") else kernel_numbers(start)
            if "lessThan" in entry:
                hit = low <= now < kernel_numbers(str(entry["lessThan"]))
            elif "lessThanOrEqual" in entry:
                top = str(entry["lessThanOrEqual"])
                if top == "*":
                    hit = low <= now
                elif top.endswith(".*"):
                    prefix = tuple(int(n) for n in top[:-2].split("."))
                    hit = low <= now and now[: len(prefix)] <= prefix
                else:
                    hit = low <= now <= kernel_numbers(top)
            else:
                hit = low == now
            if hit:
                status = entry.get("status", "unknown")
                break
        answers.add(status)
    if "affected" in answers:
        return "affected"
    return "unaffected" if answers == {"unaffected"} else None
