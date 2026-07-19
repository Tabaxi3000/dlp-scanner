"""
test_pii_extended.py
"""


import pytest

from dlp_scanner.detectors.registry import DetectorRegistry
from dlp_scanner.detectors.rules.pii_extended import (
    DOB_PATTERN,
    _validate_dob,
)


class TestDobPattern:
    @pytest.mark.parametrize(
        "text",
        [
            "03/15/1987",
            "3/5/2001",
            "12/31/1999",
            "1987-03-15",
            "2000-01-01",
            "15-Mar-1987",
            "01-Jan-2005",
            "9-dec-1975",
        ],
    )
    def test_valid_dob_formats_match(self, text: str) -> None:
        assert DOB_PATTERN.search(text) is not None

    @pytest.mark.parametrize(
        "text",
        [
            "13/15/1987",
            "00/10/1987",
            "1987-13-01",
            "1987-00-15",
            "not-a-date",
            "15-Foo-1987",
            "03/15/1887",
        ],
    )
    def test_non_dob_strings_do_not_match(self, text: str) -> None:
        assert DOB_PATTERN.search(text) is None


class TestDobValidation:
    def test_valid_slash_format(self) -> None:
        assert _validate_dob("03/15/1987") is True

    def test_valid_iso_format(self) -> None:
        assert _validate_dob("1987-03-15") is True

    def test_valid_mon_format(self) -> None:
        assert _validate_dob("15-Mar-1987") is True

    def test_rejects_feb_30(self) -> None:
        assert _validate_dob("02/30/1987") is False

    def test_rejects_apr_31(self) -> None:
        assert _validate_dob("04/31/1987") is False

    def test_rejects_future_year(self) -> None:
        assert _validate_dob("03/15/2999") is False

    def test_rejects_pre_1900(self) -> None:
        assert _validate_dob("01/01/1850") is False

    def test_rejects_garbage(self) -> None:
        assert _validate_dob("not-a-date") is False


class TestDobContextScoring:
    """
    A date near a birth-context keyword must outscore a bare date,
    which is the whole point of the low base_score plus context boost.
    """
    def _dob_score(self, text: str) -> float:
        registry = DetectorRegistry(enable_entropy = False)
        matches = registry.detect(text)
        dob = [m for m in matches if m.rule_id == "PII_DOB"]
        assert dob, f"expected a PII_DOB match in: {text!r}"
        return max(m.score for m in dob)

    def test_context_outscores_bare_date(self) -> None:
        with_context = self._dob_score("Patient DOB: 03/15/1987")
        bare = self._dob_score("Order date: 03/15/1987")
        assert with_context > bare

    def test_impossible_date_not_reported(self) -> None:
        registry = DetectorRegistry(enable_entropy = False)
        matches = registry.detect("Patient DOB: 02/30/1987")
        assert not [m for m in matches if m.rule_id == "PII_DOB"]
