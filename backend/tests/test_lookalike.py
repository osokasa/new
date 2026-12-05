from datetime import UTC, datetime

from app.collectors.lookalike import MAX_CANDIDATES, generate_lookalikes

AS_OF = datetime(2026, 12, 5, 8, tzinfo=UTC)


def _generate(label="omicron", limit=MAX_CANDIDATES):
    return generate_lookalikes(label, "test", f"{label}.test", as_of=AS_OF, limit=limit)


def test_transposition_produces_omircon():
    found = {c.candidate_domain: c for c in _generate()}
    assert found["omircon.test"].method == "adjacent_transposition"
    assert found["omircon.test"].observed_at == AS_OF


def test_every_method_is_used_and_original_excluded():
    candidates = _generate()
    domains = [c.candidate_domain for c in candidates]
    assert "omicron.test" not in domains
    assert len(domains) == len(set(domains))
    assert {c.method for c in candidates} == {
        "adjacent_transposition", "omission", "insertion", "substitution", "hyphenation", "homoglyph"}
    assert "0micron.test" in domains and "ornicron.test" in domains and "omi-cron.test" in domains


def test_candidates_are_unresolved_and_valid_labels():
    for c in _generate():
        assert (c.dns_status, c.mx_present, c.similarity_score, c.certificate_evidence) == ("unknown", None, None, None)
        assert c.status == "candidate" and c.source == "offline_generator"
        label = c.candidate_domain.removesuffix(".test")
        assert not label.startswith("-") and not label.endswith("-")


def test_cap_is_respected():
    assert len(_generate(limit=5)) == 5


def test_repeated_letters_do_not_reproduce_the_original():
    assert "google.test" not in {c.candidate_domain for c in _generate("google")}
