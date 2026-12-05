import pytest

from app.core.domain import (
    InvalidDomain,
    is_in_scope,
    matching_root,
    normalize_hostname,
    validate_domain,
)


@pytest.mark.parametrize("raw", [
    "", " ", "omicron .test", " omicron.test", "https://omicron.test", "omicron.test/path",
    "omicron.test:443", "user:pass@omicron.test", "omicron.test?q=1", "192.168.1.10", "[::1]",
    "::1", "localhost", "app.localhost", "omicron", "-omicron.test", "omicron-.test",
    "--help", "-rf.test", "a..test", "xn--zz-.test", "xn--a.test", "omicron.123",
    "a" * 64 + ".test", ("a" * 62 + ".") * 4 + "test", "omi_cron.test", "omicron.test..",
])
def test_rejects_invalid_input(raw):
    with pytest.raises(InvalidDomain):
        validate_domain(raw)


@pytest.mark.parametrize("raw, expected", [
    ("omicron.test", "omicron.test"),
    ("OMICRON.Test", "omicron.test"),
    ("omicron.test.", "omicron.test"),
    ("portal.omicron.test", "portal.omicron.test"),
    ("münchen.test", "xn--mnchen-3ya.test"),
    ("xn--mnchen-3ya.test", "xn--mnchen-3ya.test"),
])
def test_canonicalizes_valid_input(raw, expected):
    assert validate_domain(raw) == expected


def test_wildcard_only_stripped_for_collected_data():
    assert normalize_hostname("*.Portal.Omicron.Test.") == "portal.omicron.test"
    with pytest.raises(InvalidDomain):
        validate_domain("*.omicron.test")


def test_scope_uses_dot_boundary():
    assert is_in_scope("omicron.test", "omicron.test")
    assert is_in_scope("a.b.omicron.test", "omicron.test")
    assert not is_in_scope("evilomicron.test", "omicron.test")
    assert not is_in_scope("omicron.test.evil", "omicron.test")


def test_matching_root():
    roots = ["Omicron.Test."]
    assert matching_root("portal.omicron.test", roots) == "omicron.test"
    assert matching_root("evilomicron.test", roots) is None
