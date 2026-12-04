
import pytest
import html

from threatlens_ai.html_report import export_html_report


def test_export_html_report_creates_file(tmp_path):
    report = {
        "report_type": "security_log_analysis",
        "summary": {
            "failed_login_count": 2,
            "warning_count": 1,
        },
    }
    output_file = tmp_path / "security_report.html"

    saved_path = export_html_report(
        report,
        str(output_file),
    )

    assert output_file.is_file()
    assert saved_path == str(output_file.resolve())


def test_html_report_contains_report_data(tmp_path):
    report = {
        "report_type": "security_log_analysis",
        "summary": {"failed_login_count": 3},
    }
    output_file = tmp_path / "security_report.html"

    export_html_report(report, str(output_file))

    content = output_file.read_text(encoding="utf-8")

    assert "<!DOCTYPE html>" in content
    assert "ThreatLens AI Security Report" in content
    assert "security_log_analysis" in html.unescape(content)
    assert "failed_login_count" in html.unescape(content)
    assert "3" in html.unescape(content)


def test_html_report_escapes_untrusted_content(tmp_path):
    malicious_value = "<script>alert('test')</script>"
    report = {"event_message": malicious_value}
    output_file = tmp_path / "security_report.html"

    export_html_report(report, str(output_file))

    content = output_file.read_text(encoding="utf-8")

    assert malicious_value not in content
    assert html.escape(malicious_value) in content


def test_html_report_escapes_ai_generated_html_content(tmp_path):
    malicious_ai_response = (
        "Observation: <script>alert('AI test')</script>"
    )

    report = {
        "report_type": "security_log_analysis",
        "ai_analysis": {
            "status": "success",
            "is_ai_generated": True,
            "ai_analysis": malicious_ai_response,
        },
    }

    output_file = tmp_path / "ai_security_report.html"

    export_html_report(report, str(output_file))

    content = output_file.read_text(encoding="utf-8")

    # AI output must remain escaped inside the report's JSON section.
    assert malicious_ai_response not in content
    assert html.escape(malicious_ai_response) in content



def test_html_report_displays_summary_and_security_findings(tmp_path):
    report = {
        "report_type": "security_log_analysis",
        "generated_at_utc": "2026-10-27T10:00:00+00:00",
        "file_path": "auth.log",
        "summary": {
            "total_lines": 20,
            "failed_login_count": 8,
            "warning_count": 2,
            "error_count": 1,
            "unique_source_ips": 1,
            "suspicious_event_count": 1,
        },
        "repeated_failed_login_ips": [
            {"ip": "192.0.2.10", "count": 8, "severity": "medium"}
        ],
        "suspicious_events": [
            {
                "line_number": 7,
                "event_type": "failed_login",
                "message": "Failed password for admin",
            }
        ],
    }
    output_file = tmp_path / "dashboard.html"

    export_html_report(report, str(output_file))
    content = output_file.read_text(encoding="utf-8")

    assert "Analysis Summary" in content
    assert "Total Log Lines" in content
    assert "Failed Logins" in content
    assert "Repeated Failed-Login IPs" in content
    assert "192.0.2.10" in content
    assert "medium" in content
    assert "Suspicious Events" in content
    assert "Failed password for admin" in content


def test_html_report_escapes_malicious_event_fields(tmp_path):
    report = {
        "report_type": "security_log_analysis",
        "summary": {},
        "suspicious_events": [
            {
                "line_number": 1,
                "event_type": "<script>alert(1)</script>",
                "message": "<img src=x onerror=alert(1)>",
            }
        ],
    }
    output_file = tmp_path / "safe_dashboard.html"

    export_html_report(report, str(output_file))
    content = output_file.read_text(encoding="utf-8")

    assert "<script>alert(1)</script>" not in content
    assert "<img src=x onerror=alert(1)>" not in content
    assert "&lt;script&gt;" in content
    assert "&lt;img" in content


def test_html_report_does_not_overwrite_source_log(tmp_path):
    source_log = tmp_path / "auth.log"
    source_log.write_text(
        "Failed password for admin\n",
        encoding="utf-8",
    )

    report = {
        "report_type": "security_log_analysis",
        "file_path": str(source_log),
        "summary": {},
        "suspicious_events": [],
        "repeated_failed_login_ips": [],
    }

    original_content = source_log.read_text(encoding="utf-8")

    with pytest.raises(ValueError, match="must not overwrite"):
        export_html_report(report, str(source_log))

    assert source_log.read_text(encoding="utf-8") == original_content


def test_html_report_displays_actual_analyzer_field_names(tmp_path):
    report = {
        "report_type": "security_log_analysis",
        "summary": {
            "failed_login_count": 8,
            "unique_source_ips": 1,
        },
        "repeated_failed_login_ips": [
            {
                "ip_address": "192.0.2.25",
                "failed_login_count": 8,
                "severity": "medium",
            }
        ],
    }

    output_file = tmp_path / "actual_fields_report.html"

    export_html_report(report, str(output_file))

    content = output_file.read_text(encoding="utf-8")

    assert "192.0.2.25" in content
    assert "8" in content
    assert "medium" in content
    assert "Unknown" not in content


def test_html_report_displays_finding_explanations(tmp_path):
    report = {
        "report_type": "security_log_analysis",
        "explained_findings": [
            {
                "event_type": "repeated_failed_login",
                "ip_address": "192.0.2.10",
                "failed_login_count": 12,
                "severity": "high",
                "explanation": "Possible brute-force activity detected.",
                "recommended_action": "Review authentication logs.",
                "is_ai_generated": False,
            }
        ],
    }

    output_file = tmp_path / "security_report.html"

    export_html_report(report, str(output_file))

    content = output_file.read_text(encoding="utf-8")

    assert "Finding Explanations" in content
    assert "repeated_failed_login" in content
    assert "192.0.2.10" in content
    assert "Possible brute-force activity detected." in content
    assert "Review authentication logs." in content
    assert "Rule-based" in content


def test_html_report_handles_empty_explanations(tmp_path):
    report = {
        "report_type": "security_log_analysis",
        "explained_findings": [],
    }

    output_file = tmp_path / "security_report.html"

    export_html_report(report, str(output_file))

    content = output_file.read_text(encoding="utf-8")

    assert "No finding explanations available." in content


def test_html_report_escapes_malicious_finding_content(tmp_path):
    report = {
        "report_type": "security_log_analysis",
        "explained_findings": [
            {
                "event_type": "<script>alert('test')</script>",
                "ip_address": "<img src=x onerror=alert(1)>",
                "failed_login_count": 5,
                "severity": "high",
                "explanation": "<script>malicious()</script>",
                "recommended_action": "<img src=x onerror=alert(1)>",
                "is_ai_generated": False,
            }
        ],
    }

    output_file = tmp_path / "security_report.html"

    export_html_report(report, str(output_file))

    content = output_file.read_text(encoding="utf-8")

    assert "<script>alert('test')</script>" not in content
    assert "<script>malicious()</script>" not in content
    assert "<img src=x onerror=alert(1)>" not in content
    assert "&lt;script&gt;" in content
    assert "&lt;img" in content


def test_html_report_displays_chronological_timeline(tmp_path):
    report = {
        "report_type": "security_log_analysis",
        "investigation_timeline": [
            {
                "timestamp": "2026-10-20T09:00:00",
                "line_number": 2,
                "event_type": "failed_login",
                "message": "Failed login event",
            },
            {
                "timestamp": "2026-10-20T10:00:00",
                "line_number": 1,
                "event_type": "warning",
                "message": "Warning event",
            },
        ],
    }

    output_file = tmp_path / "timeline.html"

    export_html_report(report, str(output_file))

    content = output_file.read_text(encoding="utf-8")

    assert "Chronological Investigation Timeline" in content
    assert "2026-10-20T09:00:00" in content
    assert "2026-10-20T10:00:00" in content
    assert "Failed login event" in content
    assert "Warning event" in content

    assert content.index(
        "Failed login event"
    ) < content.index("Warning event")


def test_html_report_displays_events_without_timestamps(tmp_path):
    report = {
        "report_type": "security_log_analysis",
        "investigation_timeline": [
            {
                "timestamp": None,
                "line_number": 3,
                "event_type": "warning",
                "message": "Event without timestamp",
            }
        ],
    }

    output_file = tmp_path / "timeline.html"

    export_html_report(report, str(output_file))

    content = output_file.read_text(encoding="utf-8")

    assert "Not available" in content
    assert "Event without timestamp" in content


def test_html_report_escapes_malicious_timeline_fields(tmp_path):
    report = {
        "report_type": "security_log_analysis",
        "investigation_timeline": [
            {
                "timestamp": "<script>alert(1)</script>",
                "line_number": 1,
                "event_type": "<img src=x onerror=alert(1)>",
                "message": "<script>malicious()</script>",
            }
        ],
    }

    output_file = tmp_path / "safe_timeline.html"

    export_html_report(report, str(output_file))

    content = output_file.read_text(encoding="utf-8")

    assert "<script>alert(1)</script>" not in content
    assert "<img src=x onerror=alert(1)>" not in content
    assert "<script>malicious()</script>" not in content

    assert "&lt;script&gt;" in content
    assert "&lt;img" in content


def test_html_report_falls_back_to_suspicious_events(tmp_path):
    report = {
        "report_type": "security_log_analysis",
        "suspicious_events": [
            {
                "timestamp": "2026-10-20T09:00:00",
                "line_number": 4,
                "event_type": "failed_login",
                "message": "Legacy report event",
            }
        ],
    }

    output_file = tmp_path / "legacy_report.html"

    export_html_report(report, str(output_file))

    content = output_file.read_text(encoding="utf-8")

    assert "Legacy report event" in content
    assert "Chronological Investigation Timeline" in content


def test_html_report_displays_threat_context(tmp_path):
    """Verify that HTML reports display offline threat context."""

    report = {
        "report_type": "security_log_analysis",
        "threat_context": {
            "is_ai_generated": False,
            "assessment_note": "Context requires investigation.",
            "event_contexts": [
                {
                    "event_type": "failed_login",
                    "severity": "informational",
                    "source_ip": "192.0.2.10",
                    "interpretation": "A failed login attempt was observed.",
                    "ip_context": {
                        "category": "documentation",
                        "explanation": "This is a documentation IP address.",
                    },
                }
            ],
            "finding_contexts": [
                {
                    "event_type": "repeated_failed_login",
                    "severity": "medium",
                    "interpretation": "Repeated failed login attempts were observed.",
                    "recommended_action": "Review authentication logs.",
                }
            ],
        },
    }

    output_file = tmp_path / "threat_context_report.html"

    export_html_report(report, str(output_file))

    html_content = output_file.read_text(encoding="utf-8")

    assert "Offline Threat Context Analysis" in html_content
    assert "Event Context" in html_content
    assert "Finding Context" in html_content
    assert "documentation" in html_content
    assert "A failed login attempt was observed." in html_content
    assert "Review authentication logs." in html_content
    assert "Offline rule-based analysis" in html_content


def test_html_report_escapes_malicious_threat_context(tmp_path):
    """Verify that threat context cannot inject HTML or scripts."""

    malicious_value = '<script>alert("xss")</script>'

    report = {
        "report_type": "security_log_analysis",
        "threat_context": {
            "is_ai_generated": False,
            "assessment_note": malicious_value,
            "event_contexts": [
                {
                    "event_type": malicious_value,
                    "severity": "medium",
                    "source_ip": "192.0.2.10",
                    "interpretation": malicious_value,
                    "ip_context": {
                        "category": "documentation",
                        "explanation": malicious_value,
                    },
                }
            ],
            "finding_contexts": [],
        },
    }

    output_file = tmp_path / "safe_threat_context_report.html"

    export_html_report(report, str(output_file))

    html_content = output_file.read_text(encoding="utf-8")

    assert malicious_value not in html_content
    assert "&lt;script&gt;" in html_content
    assert "&lt;/script&gt;" in html_content
