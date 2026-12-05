"""Offline typosquatting candidates. Pure string permutations: no DNS, no HTTP, no clock."""

import re
from collections.abc import Iterator
from datetime import datetime

from app.core.domain import normalize_hostname
from app.schemas.lookalike import Lookalike, LookalikeObservation

MAX_CANDIDATES = 200
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# Single-character visual confusables (both directions).
_CONFUSABLES = {"o": "0", "0": "o", "l": "1", "1": "l", "i": "1", "e": "3", "a": "4", "s": "5"}
# Multi-character ASCII look-alikes; kept ASCII so candidates need no punycode.
_HOMOGLYPHS = {"m": "rn", "rn": "m", "w": "vv", "vv": "w", "d": "cl", "cl": "d"}


def _transpositions(label: str) -> Iterator[str]:
    for i in range(len(label) - 1):
        yield label[:i] + label[i + 1] + label[i] + label[i + 2:]


def _omissions(label: str) -> Iterator[str]:
    for i in range(len(label)):
        yield label[:i] + label[i + 1:]


def _insertions(label: str) -> Iterator[str]:
    for i, ch in enumerate(label):
        yield label[: i + 1] + ch + label[i + 1:]


def _substitutions(label: str) -> Iterator[str]:
    for i, ch in enumerate(label):
        if ch in _CONFUSABLES:
            yield label[:i] + _CONFUSABLES[ch] + label[i + 1:]


def _hyphenations(label: str) -> Iterator[str]:
    for i in range(1, len(label)):
        yield label[:i] + "-" + label[i:]


def _homoglyphs(label: str) -> Iterator[str]:
    for source, target in _HOMOGLYPHS.items():
        start = label.find(source)
        while start != -1:
            yield label[:start] + target + label[start + len(source):]
            start = label.find(source, start + 1)


_METHODS = (
    ("adjacent_transposition", _transpositions),
    ("omission", _omissions),
    ("insertion", _insertions),
    ("substitution", _substitutions),
    ("hyphenation", _hyphenations),
    ("homoglyph", _homoglyphs),
)


def generate_lookalikes(brand_label: str, suffix: str, matched_domain: str, *, as_of: datetime,
                        limit: int = MAX_CANDIDATES) -> list[Lookalike]:
    """Permutes the brand label, keeps the suffix (TLD), dedupes, drops the original, caps the list."""
    seen = {matched_domain, f"{brand_label}.{suffix}"}
    candidates: list[Lookalike] = []
    for method, permute in _METHODS:
        for label in permute(brand_label):
            domain = f"{label}.{suffix}"
            if domain in seen or not _LABEL.match(label):
                continue
            seen.add(domain)
            candidates.append(Lookalike(candidate_domain=domain, matched_domain=matched_domain,
                                        method=method, observed_at=as_of))
            if len(candidates) >= limit:
                return candidates
    return candidates


def merge_observed(generated: list[Lookalike], observed: list[LookalikeObservation], matched_domain: str,
                   *, as_of: datetime, owned: set[str]) -> list[Lookalike]:
    """Observed lookalikes come first and replace a generated twin; owned domains are never lookalikes."""
    merged: dict[str, Lookalike] = {}
    for item in observed:
        domain = normalize_hostname(item.candidate_domain)
        if domain is None or domain in owned or domain in merged:
            continue
        merged[domain] = Lookalike(
            candidate_domain=domain, matched_domain=matched_domain, method="observed",
            dns_status=item.dns_status, certificate_evidence=item.certificate_evidence,
            source=item.source, observed_at=item.observed_at or as_of,
        )
    for candidate in generated:
        if candidate.candidate_domain not in owned:
            merged.setdefault(candidate.candidate_domain, candidate)
    return list(merged.values())
