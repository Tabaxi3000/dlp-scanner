"""
pii_extended.py
"""


import re
from datetime import UTC, datetime

from dlp_scanner.detectors.base import DetectionRule


# Date of birth in three common written forms:
#   MM/DD/YYYY   (03/15/1987)
#   YYYY-MM-DD   (1987-03-15)
#   DD-Mon-YYYY  (15-Mar-1987)
# The regex constrains month/day ranges so obviously-wrong strings
# (month 13, day 32) never match; the validator rejects the impossible
# dates the regex cannot catch on its own (Feb 30, Apr 31, ...).
DOB_PATTERN = re.compile(
    r"\b(?:"
    r"(?:0?[1-9]|1[0-2])/(?:0?[1-9]|[12]\d|3[01])/(?:19|20)\d{2}"
    r"|(?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])"
    r"|(?:0?[1-9]|[12]\d|3[01])-"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)-"
    r"(?:19|20)\d{2}"
    r")\b",
    re.IGNORECASE,
)

DOB_FORMATS: tuple[str, ...] = (
    "%m/%d/%Y",
    "%Y-%m-%d",
    "%d-%b-%Y",
)

DOB_CONTEXT: list[str] = [
    "date of birth",
    "dob",
    "d.o.b",
    "birth date",
    "birthday",
    "born on",
    "born",
]


def _validate_dob(value: str) -> bool:
    """
    Parse the matched string as a real calendar date in a plausible
    birth-year range, rejecting impossible dates (Feb 30, month 13)
    """
    candidate = value.strip()
    current_year = datetime.now(UTC).year

    for fmt in DOB_FORMATS:
        try:
            parsed = datetime.strptime(candidate, fmt)  # noqa: DTZ007
        except ValueError:
            continue
        return 1900 <= parsed.year <= current_year

    return False


PII_EXTENDED_RULES: list[DetectionRule] = [
    DetectionRule(
        rule_id = "PII_DOB",
        rule_name = "Date of Birth",
        pattern = DOB_PATTERN,
        base_score = 0.12,
        context_keywords = DOB_CONTEXT,
        validator = _validate_dob,
        compliance_frameworks = ["HIPAA",
                                 "GDPR"],
    ),
]
