
import pytest

from threatlens_ai.mitre_attack import map_finding_to_attack


def test_repeated_failed_login_maps_to_t1110():
    finding = {"event_type": "repeated_failed_login"}

    result = map_finding_to_attack(finding)

    assert result is not None
    assert result["technique_id"] == "T1110"
    assert result["technique_name"] == "Brute Force"
    assert result["tactic"] == "Credential Access"
    assert result["mapping_type"] == "potential"


def test_mapping_includes_evidence_and_limitations():
    result = map_finding_to_attack({
        "event_type": "repeated_failed_login",
    })

    assert "failed login" in result["evidence"].lower()
    assert "time window" in result["limitations"].lower()
    assert "malicious intent" in result["limitations"].lower()


@pytest.mark.parametrize(
    "event_type",
    [
        "failed_login",
        "successful_login",
        "file_modified",
        "warning",
        "error",
        "critical",
        "unknown_event",
        "",
    ],
)
def test_unsupported_events_have_no_mapping(event_type):
    result = map_finding_to_attack({"event_type": event_type})

    assert result is None


def test_reject_non_dictionary_finding():
    with pytest.raises(TypeError, match="finding must be a dictionary"):
        map_finding_to_attack("invalid")


def test_reject_non_string_event_type():
    with pytest.raises(ValueError, match="event_type must be a string"):
        map_finding_to_attack({"event_type": 123})


def test_mapping_changes_do_not_modify_shared_definition():
    first = map_finding_to_attack({
        "event_type": "repeated_failed_login",
    })

    first["technique_name"] = "Modified"

    second = map_finding_to_attack({
        "event_type": "repeated_failed_login",
    })

    assert second["technique_name"] == "Brute Force"
