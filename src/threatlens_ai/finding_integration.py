
"""Integrate deterministic explanations and MITRE ATT&CK mappings."""

from threatlens_ai.finding_explainer import explain_finding
from threatlens_ai.mitre_attack import map_finding_to_attack


def explain_repeated_failed_login(findings: list) -> list:
    """Generate explanations and potential ATT&CK mappings."""

    if not isinstance(findings, list):
        raise TypeError("findings must be a list")

    explained_findings = []

    for finding in findings:
        if not isinstance(finding, dict):
            raise TypeError("Each finding must be a dictionary")

        explanation = explain_finding({
            "event_type": "repeated_failed_login",
            "severity": finding.get("severity", "unknown"),
        })

        # Keep ATT&CK metadata separate from the original detection evidence.
        mitre_attack = map_finding_to_attack({
            "event_type": "repeated_failed_login",
        })

        explained_findings.append({
            **finding,
            **explanation,
            "mitre_attack": mitre_attack,
        })

    return explained_findings
