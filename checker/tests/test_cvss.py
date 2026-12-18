import pytest

from prelaunch_check import cvss
from prelaunch_check.catalog import CHECKS


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8),
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
        ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5),
        ("AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", 4.3),
        ("AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N", 3.7),
        ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
    ],
)
def test_base_scores_match_the_specification_examples(vector, score):
    assert cvss.base_score(vector) == score


def test_roundup_is_float_safe():
    assert cvss.roundup(4.00001) == 4.1
    assert cvss.roundup(4.000001) == 4.0  # the spec ignores differences below 1e-5
    assert cvss.roundup(4.0) == 4.0
    assert cvss.roundup(4.02) == 4.1


@pytest.mark.parametrize(
    ("score", "band"), [(0, "none"), (0.1, "low"), (3.9, "low"), (4.0, "medium"), (6.9, "medium"), (7.0, "high"), (8.9, "high"), (9.0, "critical")]
)
def test_severity_bands(score, band):
    assert cvss.severity(score) == band


def test_rejects_incomplete_vectors():
    with pytest.raises(ValueError):
        cvss.parse("AV:N/AC:L")


def test_every_catalog_vector_is_valid():
    for check, spec in CHECKS.items():
        assert cvss.base_score(spec["vector"]) > 0, check
        assert spec["fix"] and spec["title"], check
