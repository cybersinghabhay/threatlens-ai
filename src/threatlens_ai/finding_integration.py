
"""Integrate deterministic explanations and MITRE ATT&CK mappings."""

from threatlens_ai.finding_explainer import explain_finding
from threatlens_ai.mitre_attack import map_finding_to_attack


def explain_repeated_failed_login(findings: list) -> list:
    """Generate evidence-aware explanations and potential ATT&CK mappings."""

    if not isinstance(findings, list):
        raise TypeError("findings must be a list")

    explained_findings = []

    for finding in findings:
        if not isinstance(finding, dict):
            raise TypeError("Each finding must be a dictionary")

        # Generate an independent mapping for each finding.
        # This prevents accidental shared-state modifications.
        mitre_attack = map_finding_to_attack({
            "event_type": "repeated_failed_login",
        })

        # Pass only the evidence needed for the explanation.
        # IP addresses and other identifying information are deliberately excluded.
        explanation = explain_finding({
            "event_type": "repeated_failed_login",
            "severity": finding.get("severity", "unknown"),
            "failed_login_count": finding.get("failed_login_count"),
        })

        explained_findings.append({
            **finding,
            **explanation,
            "mitre_attack": mitre_attack,
        })

    return explained_findings
