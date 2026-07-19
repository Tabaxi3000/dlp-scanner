"""
test_scoring.py
"""


from dlp_scanner.config import ComplianceConfig
from dlp_scanner.detectors.base import DetectorMatch
from dlp_scanner.models import Location
from dlp_scanner.scoring import (
    apply_severity_override,
    match_to_finding,
)


class TestApplySeverityOverride:
    def test_no_overrides_returns_original(self) -> None:
        assert (
            apply_severity_override("low", ["PCI_DSS"], None) == "low"
        )
        assert apply_severity_override("low", ["PCI_DSS"], {}) == "low"

    def test_raises_to_floor(self) -> None:
        result = apply_severity_override(
            "low",
            ["PCI_DSS"],
            {"PCI_DSS": "high"},
        )
        assert result == "high"

    def test_never_lowers_below_current(self) -> None:
        result = apply_severity_override(
            "critical",
            ["PCI_DSS"],
            {"PCI_DSS": "high"},
        )
        assert result == "critical"

    def test_picks_most_severe_applicable_floor(self) -> None:
        result = apply_severity_override(
            "low",
            ["PCI_DSS", "HIPAA"],
            {"PCI_DSS": "high",
             "HIPAA": "critical"},
        )
        assert result == "critical"

    def test_ignores_frameworks_without_override(self) -> None:
        result = apply_severity_override(
            "low",
            ["GDPR"],
            {"PCI_DSS": "high"},
        )
        assert result == "low"

    def test_ignores_invalid_override_value(self) -> None:
        result = apply_severity_override(
            "low",
            ["PCI_DSS"],
            {"PCI_DSS": "not-a-severity"},
        )
        assert result == "low"


class TestMatchToFindingOverride:
    def _match(self, rule_id: str, score: float) -> DetectorMatch:
        return DetectorMatch(
            rule_id = rule_id,
            rule_name = "test",
            start = 0,
            end = 4,
            matched_text = "....",
            score = score,
        )

    def test_pci_low_confidence_elevated_to_high(self) -> None:
        # FIN_CREDIT_CARD_VISA maps to PCI_DSS; 0.35 scores "low"
        match = self._match("FIN_CREDIT_CARD_VISA", 0.35)
        loc = Location(source_type = "file", uri = "cards.txt")
        finding = match_to_finding(
            match,
            "4111 1111 1111 1111",
            loc,
            "none",
            severity_overrides = {"PCI_DSS": "high"},
        )
        assert finding.severity == "high"
        # confidence is preserved; only the classification changes
        assert finding.confidence == 0.35

    def test_without_override_stays_low(self) -> None:
        match = self._match("FIN_CREDIT_CARD_VISA", 0.35)
        loc = Location(source_type = "file", uri = "cards.txt")
        finding = match_to_finding(match, "x", loc, "none")
        assert finding.severity == "low"

    def test_unrelated_framework_override_ignored(self) -> None:
        # PII_EMAIL maps to GDPR/CCPA, not PCI_DSS
        match = self._match("PII_EMAIL", 0.30)
        loc = Location(source_type = "file", uri = "x.txt")
        finding = match_to_finding(
            match,
            "a@b.com",
            loc,
            "none",
            severity_overrides = {"PCI_DSS": "critical"},
        )
        assert finding.severity == "low"


class TestComplianceConfigOverrides:
    def test_defaults_to_empty(self) -> None:
        assert ComplianceConfig().severity_overrides == {}

    def test_accepts_overrides(self) -> None:
        cfg = ComplianceConfig(
            severity_overrides = {"PCI_DSS": "high"},
        )
        assert cfg.severity_overrides["PCI_DSS"] == "high"
