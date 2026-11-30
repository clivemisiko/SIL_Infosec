#!/usr/bin/env python3
"""Catch AI-hallucinated and suspicious dependencies before they are installed.

AI coding assistants sometimes suggest packages that do not exist. Attackers
watch for those names, register them on PyPI or npm, and wait for someone to
"pip install" the suggestion ("slopsquatting"). A vulnerability scanner (OSV,
Dependabot) cannot help: a brand-new malicious package has no CVE yet.

For each dependency this script checks the public registry and fails when:
  * the package does not exist (hallucinated name, or a typo), or
  * its first release is younger than --min-age-days (default 90), unless
    it is listed in approved-dependencies.txt after a human review.
It warns when:
  * the package has very few releases, or
  * the name is one edit away from a popular package (possible typosquat).

Usage:
  check_dependencies.py requirements.txt [more files...]   # pre-commit passes changed files
  check_dependencies.py --all                              # every requirements*.txt / package.json in the repo

Standard library only, so it runs anywhere Python 3.10+ runs.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
APPROVED_FILE = Path(__file__).with_name("approved-dependencies.txt")

# Short list of very popular names, enough to catch the classic one-letter typos.
POPULAR = {
    "pypi": [
        "requests",
        "urllib3",
        "numpy",
        "pandas",
        "django",
        "flask",
        "fastapi",
        "pydantic",
        "sqlalchemy",
        "psycopg",
        "psycopg2",
        "psycopg2-binary",
        "cryptography",
        "pyjwt",
        "boto3",
        "botocore",
        "httpx",
        "uvicorn",
        "gunicorn",
        "celery",
        "redis",
        "pytest",
        "setuptools",
        "pip",
        "wheel",
        "openai",
        "anthropic",
        "langchain",
        "transformers",
        "torch",
        "tensorflow",
        "scikit-learn",
        "matplotlib",
        "pillow",
        "pyyaml",
        "jinja2",
        "click",
        "rich",
        "beautifulsoup4",
        "lxml",
        "selenium",
        "paramiko",
        "google-cloud-storage",
        "google-auth",
        "python-dotenv",
        "aiohttp",
        "marshmallow",
        "alembic",
    ],
    "npm": [
        "react",
        "react-dom",
        "express",
        "lodash",
        "axios",
        "next",
        "vue",
        "typescript",
        "webpack",
        "jest",
        "moment",
        "dayjs",
        "chalk",
        "commander",
        "dotenv",
        "jsonwebtoken",
        "bcrypt",
        "mongoose",
        "pg",
        "openai",
        "@anthropic-ai/sdk",
        "zod",
        "eslint",
        "prettier",
        "vite",
        "tailwindcss",
    ],
}


@dataclass
class Result:
    ecosystem: str
    name: str
    source: str
    status: str  # OK | WARN | FAIL | ERROR
    detail: str


Fetcher = Callable[[str], dict | None]  # URL -> parsed JSON, or None for 404


def http_fetch(url: str) -> dict | None:
    if not url.startswith(("https://pypi.org/", "https://registry.npmjs.org/")):
        raise ValueError(f"unexpected registry URL: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "sil-dependency-check/1.0"})  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=15) as response:  # noqa: S310 - scheme and host checked above
            return json.load(response)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def normalise(name: str) -> str:
    """PEP 503 normalisation: Foo_Bar.baz -> foo-bar-baz."""
    return re.sub(r"[-_.]+", "-", name).lower()


# ----------------------------------------------------------------------- parsing

_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def parse_requirements(path: Path, _seen: set[Path] | None = None) -> list[str]:
    seen = _seen or set()
    if path in seen:
        return []
    seen.add(path)
    names: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith(("-r ", "--requirement ")):
            names += parse_requirements(path.parent / line.split(maxsplit=1)[1], seen)
            continue
        if line.startswith("-") or "://" in line:  # options, URLs and VCS installs need manual review
            continue
        match = _REQ_NAME.match(line)
        if match:
            names.append(normalise(match.group(1)))
    return names


def parse_package_json(path: Path) -> list[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        names.update(data.get(section, {}).keys())
    return sorted(names)


def load_approved() -> set[str]:
    if not APPROVED_FILE.exists():
        return set()
    lines = APPROVED_FILE.read_text(encoding="utf-8").splitlines()
    return {normalise(line.split("#", 1)[0].strip()) for line in lines if line.split("#", 1)[0].strip()}


# ----------------------------------------------------------------------- checks


def _first_release_pypi(data: dict) -> tuple[datetime | None, int]:
    times = [
        datetime.fromisoformat(f["upload_time_iso_8601"].replace("Z", "+00:00"))
        for files in data.get("releases", {}).values()
        for f in files
        if f.get("upload_time_iso_8601")
    ]
    return (min(times) if times else None), len(data.get("releases", {}))


def _first_release_npm(data: dict) -> tuple[datetime | None, int]:
    created = data.get("time", {}).get("created")
    first = datetime.fromisoformat(created.replace("Z", "+00:00")) if created else None
    return first, len(data.get("versions", {}))


def edit_distance(a: str, b: str) -> int:
    """Optimal string alignment distance: insert, delete, substitute, or swap
    two adjacent characters each count as one edit ("reqeusts" -> 1)."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def _lookalike(name: str, ecosystem: str) -> str | None:
    """A name within one edit (two for long names) of a popular package."""
    if name in POPULAR[ecosystem]:
        return None
    for popular in POPULAR[ecosystem]:
        limit = 2 if len(popular) >= 10 else 1
        if name != popular and edit_distance(name, popular) <= limit:
            return popular
    return None


def check(
    name: str,
    ecosystem: str,
    source: str,
    *,
    fetch: Fetcher,
    approved: set[str],
    min_age_days: int,
    now: datetime,
) -> Result:
    url = (
        f"https://pypi.org/pypi/{name}/json"
        if ecosystem == "pypi"
        else f"https://registry.npmjs.org/{name.replace('/', '%2F')}"
    )
    try:
        data = fetch(url)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        return Result(ecosystem, name, source, "ERROR", f"registry not reachable: {exc}")

    if data is None:
        return Result(
            ecosystem,
            name,
            source,
            "FAIL",
            "does not exist in the public registry. Possibly an AI-hallucinated name: "
            "anyone could register it with malicious code. Remove it or fix the name.",
        )

    first, releases = _first_release_pypi(data) if ecosystem == "pypi" else _first_release_npm(data)
    notes: list[str] = []
    status = "OK"
    if first is not None:
        age = (now - first).days
        if age < min_age_days and name not in approved:
            return Result(
                ecosystem,
                name,
                source,
                "FAIL",
                f"first published {age} days ago (< {min_age_days}). New packages need security review; "
                f"add to approved-dependencies.txt after review.",
            )
        notes.append(f"first release {age} days ago")
    if releases < 3:
        status = "WARN"
        notes.append(f"only {releases} release(s)")
    similar = _lookalike(name, ecosystem)
    if similar:
        status = "WARN"
        notes.append(f"name is very close to popular package '{similar}': check for typosquatting")
    return Result(ecosystem, name, source, status, "; ".join(notes))


def discover(all_files: bool, paths: Iterable[str]) -> list[Path]:
    if not all_files:
        return [Path(p) for p in paths]
    found = [*ROOT.rglob("requirements*.txt"), *ROOT.rglob("package.json")]
    return [p for p in found if "node_modules" not in p.parts and ".venv" not in p.parts]


def run(files: list[Path], *, fetch: Fetcher, min_age_days: int, fail_on_error: bool) -> int:
    approved = load_approved()
    now = datetime.now(UTC)
    results: list[Result] = []
    checked: set[tuple[str, str]] = set()
    for path in files:
        ecosystem = "npm" if path.name == "package.json" else "pypi"
        names = parse_package_json(path) if ecosystem == "npm" else parse_requirements(path)
        for name in names:
            if (ecosystem, name) in checked:
                continue
            checked.add((ecosystem, name))
            results.append(
                check(
                    name,
                    ecosystem,
                    str(path),
                    fetch=fetch,
                    approved=approved,
                    min_age_days=min_age_days,
                    now=now,
                )
            )

    for r in results:
        print(f"[{r.status:<5}] {r.ecosystem:<4} {r.name:<28} {r.detail}  ({r.source})")
    failed = [r for r in results if r.status == "FAIL" or (fail_on_error and r.status == "ERROR")]
    print(f"\n{len(results)} dependencies checked, {len(failed)} blocking problem(s).")
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("files", nargs="*", help="requirements*.txt or package.json files")
    parser.add_argument("--all", action="store_true", help="scan every dependency file in the repository")
    parser.add_argument("--min-age-days", type=int, default=90)
    parser.add_argument(
        "--fail-on-error",
        action="store_true",
        help="treat an unreachable registry as a failure (use in CI; fail closed)",
    )
    args = parser.parse_args(argv)
    files = discover(args.all, args.files)
    if not files:
        print("No dependency files to check.")
        return 0
    return run(files, fetch=http_fetch, min_age_days=args.min_age_days, fail_on_error=args.fail_on_error)


if __name__ == "__main__":
    sys.exit(main())
