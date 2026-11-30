"""Offline tests for check_dependencies.py using a fake registry."""

import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import check_dependencies as cd

NOW = datetime(2026, 12, 1, tzinfo=UTC)


def pypi(first_release_days_ago: int, releases: int = 10) -> dict:
    when = (NOW - timedelta(days=first_release_days_ago)).isoformat()
    return {"releases": {f"1.{i}": [{"upload_time_iso_8601": when}] for i in range(releases)}}


REGISTRY = {
    "https://pypi.org/pypi/fastapi/json": pypi(2500),
    "https://pypi.org/pypi/fastapi-jwt-guardian/json": pypi(6, releases=1),  # registered last week
    "https://pypi.org/pypi/reqeusts/json": pypi(900),  # typosquat of requests
    "https://registry.npmjs.org/express": {
        "time": {"created": "2010-12-29T19:38:25Z"},
        "versions": {"1": {}, "2": {}, "3": {}},
    },
}


def fake_fetch(url: str):
    return REGISTRY.get(url)  # anything unknown -> None (404)


def run_check(name, eco="pypi", approved=frozenset()):
    return cd.check(name, eco, "test", fetch=fake_fetch, approved=set(approved), min_age_days=90, now=NOW)


def test_established_package_passes():
    assert run_check("fastapi").status == "OK"


def test_hallucinated_package_fails():
    result = run_check("fastapi-security-middleware-pro")
    assert result.status == "FAIL"
    assert "does not exist" in result.detail


def test_brand_new_package_fails_until_approved():
    assert run_check("fastapi-jwt-guardian").status == "FAIL"
    assert run_check("fastapi-jwt-guardian", approved={"fastapi-jwt-guardian"}).status == "WARN"  # 1 release


def test_typosquat_warns():
    result = run_check("reqeusts")
    assert result.status == "WARN"
    assert "requests" in result.detail


def test_edit_distance():
    assert cd.edit_distance("reqeusts", "requests") == 1  # swapped letters
    assert cd.edit_distance("requets", "requests") == 1  # missing letter
    assert cd.edit_distance("django", "django") == 0


def test_legitimate_similar_names_do_not_warn():
    assert cd._lookalike("psycopg", "pypi") is None  # it is itself on the list
    assert cd._lookalike("starlette", "pypi") is None


def test_npm_packages_are_checked():
    assert run_check("express", eco="npm").status == "OK"
    assert run_check("express-jwt-secure-ai", eco="npm").status == "FAIL"


def test_requirements_parsing(tmp_path):
    base = tmp_path / "base.txt"
    base.write_text("Flask_Login==0.6 # comment\n")
    req = tmp_path / "requirements.txt"
    req.write_text(
        "-r base.txt\nfastapi>=0.115,<1\npyjwt[crypto]>=2.10\n--index-url https://x\ngit+https://github.com/a/b\n"
    )
    assert cd.parse_requirements(req) == ["flask-login", "fastapi", "pyjwt"]


def test_exit_code_reflects_failures(tmp_path, monkeypatch):
    req = tmp_path / "requirements.txt"
    req.write_text("fastapi\nfastapi-security-middleware-pro\n")
    monkeypatch.setattr(cd, "load_approved", lambda: set())
    assert cd.run([req], fetch=fake_fetch, min_age_days=90, fail_on_error=True) == 1
    req.write_text("fastapi\n")
    assert cd.run([req], fetch=fake_fetch, min_age_days=90, fail_on_error=True) == 0
