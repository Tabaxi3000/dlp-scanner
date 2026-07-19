"""
html_report.py
"""


import html
from datetime import UTC, datetime

from dlp_scanner.models import Finding, ScanResult


# Hex equivalents of the Rich SEVERITY_COLORS used by the console
# reporter, so the two outputs read the same way.
SEVERITY_HEX: dict[str, str] = {
    "critical": "#b91c1c",
    "high": "#dc2626",
    "medium": "#d97706",
    "low": "#16a34a",
}

SEVERITY_ORDER_LIST: tuple[str, ...] = (
    "critical",
    "high",
    "medium",
    "low",
)


class HtmlReporter:
    """
    Standalone, self-contained HTML report with a sortable findings
    table, severity color coding, and a summary section. No external
    assets: all CSS and JS are inlined so the file opens anywhere.
    """
    def generate(self, result: ScanResult) -> str:
        """
        Generate a complete HTML document as a string
        """
        rows = "\n".join(
            _finding_row(f) for f in result.findings
        )
        return _DOCUMENT.format(
            style = _STYLE,
            script = _SCRIPT,
            summary = _summary_section(result),
            rows = rows or _EMPTY_ROW,
            generated_at = html.escape(
                datetime.now(UTC).isoformat(timespec = "seconds")
            ),
            scan_id = html.escape(result.scan_id),
        )


def _summary_section(result: ScanResult) -> str:
    """
    Build the summary block with severity and framework counts
    """
    by_sev = result.findings_by_severity
    sev_cards = "\n".join(
        _severity_card(sev, by_sev.get(sev, 0))
        for sev in SEVERITY_ORDER_LIST
    )

    by_fw = result.findings_by_framework
    if by_fw:
        fw_items = "\n".join(
            f"<li><span>{html.escape(fw)}</span>"
            f"<strong>{count}</strong></li>"
            for fw, count in sorted(by_fw.items())
        )
        fw_block = f"<ul class='frameworks'>{fw_items}</ul>"
    else:
        fw_block = "<p class='muted'>No framework mappings.</p>"

    return _SUMMARY.format(
        total = len(result.findings),
        targets = result.targets_scanned,
        errors = len(result.errors),
        severity_cards = sev_cards,
        frameworks = fw_block,
    )


def _severity_card(severity: str, count: int) -> str:
    """
    Build one severity count card
    """
    color = SEVERITY_HEX.get(severity, "#6b7280")
    return (
        f"<div class='sev-card' style='border-color:{color}'>"
        f"<div class='sev-count' style='color:{color}'>{count}</div>"
        f"<div class='sev-label'>{html.escape(severity)}</div>"
        f"</div>"
    )


def _finding_row(finding: Finding) -> str:
    """
    Build one findings-table row, escaping all dynamic content
    """
    color = SEVERITY_HEX.get(finding.severity, "#6b7280")
    loc = finding.location.uri
    if finding.location.line is not None:
        loc += f":{finding.location.line}"
    if finding.location.table_name:
        loc += f" [{html.escape(finding.location.table_name)}]"

    frameworks = ", ".join(finding.compliance_frameworks)
    confidence_pct = f"{finding.confidence:.0%}"

    return (
        "<tr>"
        f"<td data-sort='{html.escape(finding.severity)}'>"
        f"<span class='badge' style='background:{color}'>"
        f"{html.escape(finding.severity.upper())}</span></td>"
        f"<td>{html.escape(finding.rule_name)}</td>"
        f"<td>{html.escape(loc)}</td>"
        f"<td data-sort='{finding.confidence:.4f}'>{confidence_pct}</td>"
        f"<td>{html.escape(finding.redacted_snippet)}</td>"
        f"<td>{html.escape(frameworks)}</td>"
        "</tr>"
    )


_EMPTY_ROW: str = (
    "<tr><td colspan='6' class='muted'>"
    "No findings detected.</td></tr>"
)

_STYLE: str = """
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI",
    Roboto, Helvetica, Arial, sans-serif;
  margin: 0; padding: 2rem; background: #f8fafc; color: #0f172a;
}
h1 { margin: 0 0 0.25rem; font-size: 1.5rem; }
.muted { color: #64748b; }
.meta { color: #64748b; font-size: 0.85rem; margin-bottom: 1.5rem; }
.summary { display: flex; gap: 2rem; flex-wrap: wrap;
  margin-bottom: 2rem; }
.sev-cards { display: flex; gap: 1rem; flex-wrap: wrap; }
.sev-card { border: 2px solid; border-radius: 8px; padding: 0.75rem 1.25rem;
  text-align: center; min-width: 90px; background: #fff; }
.sev-count { font-size: 1.75rem; font-weight: 700; }
.sev-label { text-transform: uppercase; font-size: 0.7rem;
  letter-spacing: 0.05em; color: #64748b; }
.frameworks { list-style: none; padding: 0; margin: 0; }
.frameworks li { display: flex; justify-content: space-between;
  gap: 1rem; padding: 0.15rem 0; }
table { border-collapse: collapse; width: 100%; background: #fff;
  box-shadow: 0 1px 3px rgba(0,0,0,0.1); border-radius: 8px;
  overflow: hidden; }
th, td { text-align: left; padding: 0.6rem 0.8rem;
  border-bottom: 1px solid #e2e8f0; font-size: 0.9rem;
  vertical-align: top; word-break: break-word; }
th { background: #f1f5f9; cursor: pointer; user-select: none;
  position: sticky; top: 0; }
th:hover { background: #e2e8f0; }
th::after { content: " \\2195"; color: #94a3b8; font-size: 0.75rem; }
.badge { color: #fff; padding: 0.1rem 0.5rem; border-radius: 4px;
  font-size: 0.7rem; font-weight: 700; }
@media (prefers-color-scheme: dark) {
  body { background: #0f172a; color: #e2e8f0; }
  .sev-card, table { background: #1e293b; }
  th { background: #334155; } th:hover { background: #475569; }
  td, th { border-color: #334155; }
}
"""

_SCRIPT: str = """
function sortTable(idx, header) {
  var table = header.closest('table');
  var tbody = table.tBodies[0];
  var rows = Array.prototype.slice.call(tbody.rows);
  var asc = header.getAttribute('data-asc') !== 'true';
  header.setAttribute('data-asc', asc ? 'true' : 'false');
  rows.sort(function (a, b) {
    var x = cellKey(a.cells[idx]);
    var y = cellKey(b.cells[idx]);
    if (x < y) return asc ? -1 : 1;
    if (x > y) return asc ? 1 : -1;
    return 0;
  });
  rows.forEach(function (r) { tbody.appendChild(r); });
}
function cellKey(cell) {
  if (!cell) return '';
  var s = cell.getAttribute('data-sort');
  if (s === null) s = cell.textContent.trim();
  var n = parseFloat(s);
  return isNaN(n) ? s.toLowerCase() : n;
}
"""

_SUMMARY: str = """
<div class="summary">
  <div>
    <h2 style="margin:0 0 0.5rem;font-size:1rem;">Findings</h2>
    <div class="sev-cards">{severity_cards}</div>
    <p class="muted" style="margin-top:0.75rem;">
      {total} findings across {targets} targets &middot;
      {errors} error(s)
    </p>
  </div>
  <div>
    <h2 style="margin:0 0 0.5rem;font-size:1rem;">By Framework</h2>
    {frameworks}
  </div>
</div>
"""

_DOCUMENT: str = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DLP Scan Report</title>
<style>{style}</style>
</head>
<body>
<h1>DLP Scan Report</h1>
<p class="meta">Scan {scan_id} &middot; generated {generated_at}</p>
{summary}
<table>
<thead>
<tr>
<th onclick="sortTable(0, this)">Severity</th>
<th onclick="sortTable(1, this)">Rule</th>
<th onclick="sortTable(2, this)">Location</th>
<th onclick="sortTable(3, this)">Confidence</th>
<th onclick="sortTable(4, this)">Snippet</th>
<th onclick="sortTable(5, this)">Compliance</th>
</tr>
</thead>
<tbody>
{rows}
</tbody>
</table>
<script>{script}</script>
</body>
</html>
"""
