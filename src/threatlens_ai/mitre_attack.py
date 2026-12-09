
"""Map supported ThreatLens findings to MITRE ATT&CK.

Mappings are potential associations, not confirmation of malicious activity.
This module works offline and does not modify the original evidence.
"""

from copy import deepcopy


# Keep ATT&CK metadata separate from detected evidence.
# T1110 is the parent technique because current log evidence cannot
# reliably distinguish password guessing, spraying, or credential stuffing.
ATTACK_MAPPINGS = {
    "repeated_failed_login": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "mapping_type": "potential",
        "evidence": (
            "Failed login entries from the same source IP reached "
            "the configured detection threshold."
        ),
        "limitations": (
            "The detection counts failures across the entire log file. "
            "It does not establish malicious intent, use a time window, "
            "correlate accounts, or confirm a successful compromise."
        ),
        "reference": "https://attack.mitre.org/techniques/T1110/",
    },
}


def map_finding_to_attack(finding: dict) -> dict | None:
    """Return potential ATT&CK metadata for a supported finding."""

    if not isinstance(finding, dict):
        raise TypeError("finding must be a dictionary")

    event_type = finding.get("event_type", "")

    if not isinstance(event_type, str):
        raise ValueError("event_type must be a string")

    mapping = ATTACK_MAPPINGS.get(event_type)

    # Unknown or unsupported events must not receive speculative mappings.
    if mapping is None:
        return None

    # Return a copy so callers cannot accidentally modify the shared mapping.
    return deepcopy(mapping)
