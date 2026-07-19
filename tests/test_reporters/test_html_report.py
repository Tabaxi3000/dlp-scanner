"""
test_html_report.py
"""


import pytest

from dlp_scanner.models import (
    Finding,
    Location,
    ScanResult,
)
from dlp_scanner.reporters.html_report import HtmlReporter


@pytest.fixture
def result_with_findings() -> ScanResult:
    """
    Provide a ScanResult with test findings
    """
    result = ScanResult(targets_scanned = 3)
    result.findings = [
        Finding(
            rule_id = "PII_SSN",
            rule_name = "US Social Security Number",
            severity = "critical",
            confidence = 0.95,
            location = Location(
                source_type = "file",
                uri = "employees.csv",
                line = 2,
            ),
            redacted_snippet = "SSN: ***-**-6789",
            compliance_frameworks = ["HIPAA",
                                     "CCPA"],
            remediation = "Encrypt SSN data",
        ),
        Finding(
            rule_id = "PII_EMAIL",
            rule_name = "Email Address",
            severity = "medium",
            confidence = 0.65,
            location = Location(
                source_type = "file",
                uri = "contacts.json",
            ),
            redacted_snippet = "j***@example.com",
            compliance_frameworks = ["GDPR"],
            remediation = "Hash emails",
        ),
    ]
    return result


class TestHtmlReporter:
    def test_is_standalone_document(
        self,
        result_with_findings: ScanResult,
    ) -> None:
        output = HtmlReporter().generate(result_with_findings)
        assert output.lstrip().startswith("<!DOCTYPE html>")
        assert "</html>" in output

    def test_self_contained_no_external_assets(
        self,
        result_with_findings: ScanResult,
    ) -> None:
        output = HtmlReporter().generate(result_with_findings)
        # inline style + script, no remote links or scripts
        assert "<style>" in output
        assert "<script>" in output
        assert "http://" not in output
        assert "src=" not in output
        assert 'rel="stylesheet"' not in output

    def test_contains_findings(
        self,
        result_with_findings: ScanResult,
    ) -> None:
        output = HtmlReporter().generate(result_with_findings)
        assert "US Social Security Number" in output
        assert "Email Address" in output
        assert "employees.csv" in output
        assert "CRITICAL" in output

    def test_has_sortable_headers(
        self,
        result_with_findings: ScanResult,
    ) -> None:
        output = HtmlReporter().generate(result_with_findings)
        assert "sortTable(" in output
        assert "onclick=" in output

    def test_summary_counts(
        self,
        result_with_findings: ScanResult,
    ) -> None:
        output = HtmlReporter().generate(result_with_findings)
        # one critical + one medium, three targets
        assert "3 targets" in output or "3 targets" in output
        assert "By Framework" in output
        assert "HIPAA" in output
        assert "GDPR" in output

    def test_empty_result(self) -> None:
        output = HtmlReporter().generate(ScanResult(targets_scanned = 5))
        assert "No findings detected." in output
        assert output.lstrip().startswith("<!DOCTYPE html>")

    def test_escapes_html_in_finding_fields(self) -> None:
        result = ScanResult(targets_scanned = 1)
        result.findings = [
            Finding(
                rule_id = "PII_SSN",
                rule_name = "<script>alert(1)</script>",
                severity = "high",
                confidence = 0.7,
                location = Location(
                    source_type = "file",
                    uri = "a&b<>.txt",
                ),
                redacted_snippet = "<img src=x onerror=alert(2)>",
                compliance_frameworks = ["GDPR"],
            ),
        ]
        output = HtmlReporter().generate(result)
        # raw injected markup must not survive into the document
        assert "<script>alert(1)</script>" not in output
        assert "<img src=x onerror=alert(2)>" not in output
        # it should appear escaped instead
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in output
        assert "a&amp;b&lt;&gt;.txt" in output
