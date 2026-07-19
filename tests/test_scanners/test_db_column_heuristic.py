"""
test_db_column_heuristic.py
"""


import sqlite3
from pathlib import Path

import pytest

from dlp_scanner.config import ScanConfig
from dlp_scanner.detectors.base import DetectorMatch
from dlp_scanner.detectors.registry import DetectorRegistry
from dlp_scanner.scanners.db_scanner import (
    DatabaseScanner,
    boost_matches_for_column,
    classify_column_name,
)


class TestClassifyColumnName:
    @pytest.mark.parametrize(
        "name,expected",
        [
            ("ssn", "PII_SSN"),
            ("employee_ssn", "PII_SSN"),
            ("SocialSecurity", None),
            ("social_sec_num", "PII_SSN"),
            ("credit_card_number", "FIN_CREDIT_CARD"),
            ("card_num", "FIN_CREDIT_CARD"),
            ("pan", "FIN_CREDIT_CARD"),
            ("email_address", "PII_EMAIL"),
            ("patient_dob", "PII_DOB"),
            ("date_of_birth", "PII_DOB"),
            ("home_phone", "PII_PHONE"),
            ("first_name", None),
            ("notes", None),
            ("", None),
        ],
    )
    def test_classification(
        self,
        name: str,
        expected: str | None,
    ) -> None:
        assert classify_column_name(name) == expected


class TestBoostMatchesForColumn:
    def _match(self, rule_id: str, score: float) -> DetectorMatch:
        return DetectorMatch(
            rule_id = rule_id,
            rule_name = "test",
            start = 0,
            end = 4,
            matched_text = "....",
            score = score,
        )

    def test_boosts_matching_rule(self) -> None:
        matches = [self._match("PII_SSN", 0.5)]
        out = boost_matches_for_column(matches, "ssn", boost = 0.2)
        assert out[0].score == pytest.approx(0.7)

    def test_leaves_unrelated_rule_untouched(self) -> None:
        matches = [self._match("PII_EMAIL", 0.5)]
        out = boost_matches_for_column(matches, "ssn", boost = 0.2)
        assert out[0].score == 0.5

    def test_no_hint_returns_unchanged(self) -> None:
        matches = [self._match("PII_SSN", 0.5)]
        out = boost_matches_for_column(matches, "notes", boost = 0.2)
        assert out[0].score == 0.5

    def test_boost_caps_at_one(self) -> None:
        matches = [self._match("PII_SSN", 0.95)]
        out = boost_matches_for_column(matches, "ssn", boost = 0.2)
        assert out[0].score == 1.0

    def test_prefix_matches_specific_card_rules(self) -> None:
        matches = [self._match("FIN_CREDIT_CARD_VISA", 0.5)]
        out = boost_matches_for_column(
            matches,
            "credit_card_number",
            boost = 0.2,
        )
        assert out[0].score == pytest.approx(0.7)


class TestColumnHeuristicEndToEnd:
    def _db(self, temp_dir: Path) -> str:
        db_path = temp_dir / "heuristic.db"
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            "CREATE TABLE records (ssn TEXT, notes TEXT)"
        )
        # same SSN value in a name-hinted column and a neutral one
        conn.execute(
            "INSERT INTO records (ssn, notes) VALUES (?, ?)",
            ("234-56-7890", "234-56-7890"),
        )
        conn.commit()
        conn.close()
        return f"sqlite:///{db_path}"

    def test_named_column_outscores_neutral_column(
        self,
        temp_dir: Path,
    ) -> None:
        uri = self._db(temp_dir)
        scanner = DatabaseScanner(
            config = ScanConfig(),
            registry = DetectorRegistry(),
        )
        result = scanner.scan(uri)

        by_col = {
            f.location.column_name: f
            for f in result.findings
            if f.rule_id == "PII_SSN"
        }
        assert "ssn" in by_col
        assert "notes" in by_col
        assert by_col["ssn"].confidence > by_col["notes"].confidence
