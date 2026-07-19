"""
scoring.py
"""


import structlog

from dlp_scanner.compliance import (
    get_frameworks_for_rule,
    get_remediation_for_rule,
    score_to_severity,
)
from dlp_scanner.constants import (
    SEVERITY_ORDER,
    RedactionStyle,
    Severity,
)
from dlp_scanner.detectors.base import DetectorMatch
from dlp_scanner.models import Finding, Location
from dlp_scanner.redaction import redact


log = structlog.get_logger()


def apply_severity_override(
    severity: Severity,
    frameworks: list[str],
    overrides: dict[str, str] | None,
) -> Severity:
    """
    Raise a finding's severity to the most severe floor required by any
    of its compliance frameworks. A framework can only raise severity,
    never lower it, and the confidence score is left untouched, so the
    override is a policy decision layered on top of detection accuracy.
    """
    if not overrides:
        return severity

    best = severity
    best_rank = SEVERITY_ORDER[severity]

    for framework in frameworks:
        floor = overrides.get(framework)
        if floor is None:
            continue
        floor_rank = SEVERITY_ORDER.get(floor)  # type: ignore[arg-type]
        if floor_rank is None:
            continue
        if floor_rank < best_rank:
            best = floor  # type: ignore[assignment]
            best_rank = floor_rank

    return best


def match_to_finding(
    match: DetectorMatch,
    text: str,
    location: Location,
    redaction_style: RedactionStyle,
    severity_overrides: dict[str, str] | None = None,
) -> Finding:
    """
    Convert a detector match into a fully classified finding
    """
    severity = score_to_severity(match.score)
    frameworks = get_frameworks_for_rule(match.rule_id)
    if match.compliance_frameworks:
        combined = (
            set(frameworks) | set(match.compliance_frameworks)
        )
        frameworks = sorted(combined)
    remediation = get_remediation_for_rule(match.rule_id)

    final_severity = apply_severity_override(
        severity,
        frameworks,
        severity_overrides,
    )
    if final_severity != severity:
        log.info(
            "severity_overridden",
            rule_id = match.rule_id,
            confidence = round(match.score, 4),
            from_severity = severity,
            to_severity = final_severity,
        )

    snippet = redact(
        text,
        match.start,
        match.end,
        style = redaction_style,
    )

    return Finding(
        rule_id = match.rule_id,
        rule_name = match.rule_name,
        severity = final_severity,
        confidence = match.score,
        location = location,
        redacted_snippet = snippet,
        compliance_frameworks = frameworks,
        remediation = remediation,
    )
