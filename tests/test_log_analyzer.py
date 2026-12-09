import pytest

from threatlens_ai.log_analyzer import analyze_log_file


def test_analyze_empty_log_file(tmp_path):
    log_file = tmp_path / "empty.log"
    log_file.write_text("", encoding="utf-8")

    report = analyze_log_file(str(log_file))

    assert report["total_lines"] == 0
    assert report["failed_login_count"] == 0
    assert report["warning_count"] == 0
    assert report["error_count"] == 0
    assert report["suspicious_events"] == []


def test_detect_failed_login(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Failed password for admin from 192.168.1.50 port 5221 ssh2\n",
        encoding="utf-8",
    )

    report = analyze_log_file(str(log_file))

    assert report["failed_login_count"] == 1
    assert report["source_ip_counts"] == {"192.168.1.50": 1}
    assert report["suspicious_events"][0]["event_type"] == "failed_login"


def test_detect_multiple_failed_logins_from_same_ip(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Failed password for admin from 192.168.1.50 port 5221 ssh2\n"
        "Failed password for root from 192.168.1.50 port 5222 ssh2\n",
        encoding="utf-8",
    )

    report = analyze_log_file(str(log_file))

    assert report["failed_login_count"] == 2
    assert report["source_ip_counts"] == {"192.168.1.50": 2}


def test_detect_warning_and_error_messages(tmp_path):
    log_file = tmp_path / "system.log"
    log_file.write_text(
        "WARNING: unusual activity\n"
        "ERROR: service unavailable\n"
        "CRITICAL: system failure\n",
        encoding="utf-8",
    )

    report = analyze_log_file(str(log_file))

    assert report["warning_count"] == 1
    assert report["error_count"] == 2


def test_missing_log_file_raises_error(tmp_path):
    log_file = tmp_path / "missing.log"

    with pytest.raises(FileNotFoundError):
        analyze_log_file(str(log_file))


def test_directory_path_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="Expected a file"):
        analyze_log_file(str(tmp_path))


def test_failed_login_matching_is_case_insensitive(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "FAILED PASSWORD for admin from 10.0.0.5\n",
        encoding="utf-8",
    )

    report = analyze_log_file(str(log_file))

    assert report["failed_login_count"] == 1
    assert report["source_ip_counts"] == {"10.0.0.5": 1}


def test_report_contains_line_numbers(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Normal system message\n"
        "Failed password for admin from 10.0.0.5\n",
        encoding="utf-8",
    )

    report = analyze_log_file(str(log_file))

    assert report["suspicious_events"][0]["line_number"] == 2


def test_detect_repeated_failed_logins(tmp_path):
    from threatlens_ai.log_analyzer import analyze_log_file

    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "\n".join(
            [
                "Failed password for admin from 192.168.1.50",
                "Failed password for root from 192.168.1.50",
                "Failed password for user from 192.168.1.50",
                "Failed password for admin from 192.168.1.50",
                "Failed password for root from 192.168.1.50",
            ]
        ),
        encoding="utf-8",
    )

    result = analyze_log_file(str(log_file))

    assert len(result["repeated_failed_login_ips"]) == 1
    finding = result["repeated_failed_login_ips"][0]
    assert finding["ip_address"] == "192.168.1.50"
    assert finding["failed_login_count"] == 5
    assert finding["severity"] == "medium"


def test_no_alert_below_threshold(tmp_path):
    from threatlens_ai.log_analyzer import analyze_log_file

    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Failed password for admin from 192.168.1.50\n"
        "Failed password for root from 192.168.1.50\n",
        encoding="utf-8",
    )

    result = analyze_log_file(str(log_file))

    assert result["repeated_failed_login_ips"] == []


def test_high_severity_for_ten_or_more_failures(tmp_path):
    from threatlens_ai.log_analyzer import analyze_log_file

    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "\n".join(
            [
                f"Failed password for admin from 192.168.1.80"
                for _ in range(10)
            ]
        ),
        encoding="utf-8",
    )

    result = analyze_log_file(str(log_file))

    finding = result["repeated_failed_login_ips"][0]
    assert finding["failed_login_count"] == 10
    assert finding["severity"] == "high"


def test_custom_failed_login_threshold(tmp_path):
    from threatlens_ai.log_analyzer import analyze_log_file

    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "\n".join(
            [
                "Failed password for admin from 192.168.1.50",
                "Failed password for root from 192.168.1.50",
                "Failed password for user from 192.168.1.50",
            ]
        ),
        encoding="utf-8",
    )

    result = analyze_log_file(
        str(log_file),
        failed_login_threshold=3,
    )

    assert len(result["repeated_failed_login_ips"]) == 1
    assert result["repeated_failed_login_ips"][0]["failed_login_count"] == 3


def test_invalid_failed_login_threshold(tmp_path):
    from threatlens_ai.log_analyzer import analyze_log_file
    import pytest

    log_file = tmp_path / "auth.log"
    log_file.write_text("", encoding="utf-8")

    for invalid_threshold in (0, -1, 2.5, True):
        with pytest.raises(ValueError, match="positive integer"):
            analyze_log_file(
                str(log_file),
                failed_login_threshold=invalid_threshold,
            )


def test_exactly_five_failed_logins_triggers_medium_alert(tmp_path):
    """Exactly five failures should trigger a medium alert."""
    from threatlens_ai.log_analyzer import analyze_log_file

    log_file = tmp_path / "five_failures.log"
    log_file.write_text(
        "".join(
            f"Failed password for admin from 192.168.1.50 port {5000 + i} ssh2\n"
            for i in range(5)
        ),
        encoding="utf-8",
    )

    result = analyze_log_file(str(log_file))

    assert result["source_ip_counts"]["192.168.1.50"] == 5
    assert result["repeated_failed_login_ips"] == [
        {
            "ip_address": "192.168.1.50",
            "failed_login_count": 5,
            "severity": "medium",
        }
    ]


def test_exactly_ten_failed_logins_triggers_high_alert(tmp_path):
    """Exactly ten failures should trigger a high alert."""
    from threatlens_ai.log_analyzer import analyze_log_file

    log_file = tmp_path / "ten_failures.log"
    log_file.write_text(
        "".join(
            f"Failed password for admin from 192.168.1.50 port {5000 + i} ssh2\n"
            for i in range(10)
        ),
        encoding="utf-8",
    )

    result = analyze_log_file(str(log_file))

    assert result["source_ip_counts"]["192.168.1.50"] == 10
    assert result["repeated_failed_login_ips"] == [
        {
            "ip_address": "192.168.1.50",
            "failed_login_count": 10,
            "severity": "high",
        }
    ]


def test_failed_login_without_ip_is_still_detected(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Failed password for admin\n",
        encoding="utf-8",
    )

    result = analyze_log_file(str(log_file))

    assert result["failed_login_count"] == 1
    assert result["source_ip_counts"] == {}
    assert len(result["suspicious_events"]) == 1
    assert result["suspicious_events"][0]["event_type"] == "failed_login"


def test_extract_timestamp_from_failed_login(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "2026-10-30 10:05:12 Failed password for admin "
        "from 192.0.2.10\n",
        encoding="utf-8",
    )

    result = analyze_log_file(str(log_file))

    event = result["suspicious_events"][0]

    assert event["timestamp"] == "2026-10-30T10:05:12"
    assert event["line_number"] == 1
    assert event["event_type"] == "failed_login"


def test_failed_login_without_timestamp_returns_none(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Failed password for admin from 192.0.2.10\n",
        encoding="utf-8",
    )

    result = analyze_log_file(str(log_file))

    event = result["suspicious_events"][0]

    assert event["timestamp"] is None


def test_invalid_timestamp_returns_none(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "2026-13-40 25:70:90 Failed password for admin "
        "from 192.0.2.10\n",
        encoding="utf-8",
    )

    result = analyze_log_file(str(log_file))

    event = result["suspicious_events"][0]

    assert event["timestamp"] is None


def test_timestamp_extraction_preserves_original_message(tmp_path):
    original_message = (
        "2026-10-30 10:05:12 Failed password for admin "
        "from 192.0.2.10"
    )

    log_file = tmp_path / "auth.log"
    log_file.write_text(original_message + "\n", encoding="utf-8")

    result = analyze_log_file(str(log_file))

    event = result["suspicious_events"][0]

    assert event["message"] == original_message


def test_detect_successful_login(tmp_path):
    log_file = tmp_path / "auth.log"

    log_file.write_text(
        "2026-10-30 10:06:02 Accepted password for admin "
        "from 192.0.2.10\n",
        encoding="utf-8",
    )

    result = analyze_log_file(str(log_file))

    assert len(result["suspicious_events"]) == 1

    event = result["suspicious_events"][0]

    assert event["timestamp"] == "2026-10-30T10:06:02"
    assert event["line_number"] == 1
    assert event["event_type"] == "successful_login"
    assert event["message"] == (
        "2026-10-30 10:06:02 Accepted password for admin "
        "from 192.0.2.10"
    )


def test_detect_warning_event(tmp_path):
    log_file = tmp_path / "auth.log"

    log_file.write_text(
        "2026-10-30 10:07:15 WARNING: "
        "Unusual authentication activity detected\n",
        encoding="utf-8",
    )

    result = analyze_log_file(str(log_file))

    assert len(result["suspicious_events"]) == 1

    event = result["suspicious_events"][0]

    assert event["timestamp"] == "2026-10-30T10:07:15"
    assert event["line_number"] == 1
    assert event["event_type"] == "warning"
    assert event["message"] == (
        "2026-10-30 10:07:15 WARNING: "
        "Unusual authentication activity detected"
    )


def test_detect_error_event(tmp_path):
    log_file = tmp_path / "auth.log"

    log_file.write_text(
        "2026-10-30 10:08:30 ERROR: "
        "Database connection failed\n",
        encoding="utf-8",
    )

    result = analyze_log_file(str(log_file))

    assert result["error_count"] == 1
    assert len(result["suspicious_events"]) == 1

    event = result["suspicious_events"][0]

    assert event["timestamp"] == "2026-10-30T10:08:30"
    assert event["line_number"] == 1
    assert event["event_type"] == "error"
    assert event["message"] == (
        "2026-10-30 10:08:30 ERROR: "
        "Database connection failed"
    )


def test_detect_critical_event(tmp_path):
    log_file = tmp_path / "auth.log"

    log_file.write_text(
        "2026-10-30 10:09:45 CRITICAL: "
        "Unauthorized system access detected\n",
        encoding="utf-8",
    )

    result = analyze_log_file(str(log_file))

    assert result["error_count"] == 1
    assert len(result["suspicious_events"]) == 1

    event = result["suspicious_events"][0]

    assert event["timestamp"] == "2026-10-30T10:09:45"
    assert event["line_number"] == 1
    assert event["event_type"] == "critical"
    assert event["message"] == (
        "2026-10-30 10:09:45 CRITICAL: "
        "Unauthorized system access detected"
    )

def test_failed_login_has_informational_severity(tmp_path):
    log_file = tmp_path / "failed.log"
    log_file.write_text("Failed password for admin", encoding="utf-8")

    result = analyze_log_file(log_file)

    assert result["suspicious_events"][0]["severity"] == "informational"


def test_successful_login_has_informational_severity(tmp_path):
    log_file = tmp_path / "success.log"
    log_file.write_text("Accepted password for admin", encoding="utf-8")

    result = analyze_log_file(log_file)

    assert result["suspicious_events"][0]["severity"] == "informational"


def test_warning_has_low_severity(tmp_path):
    log_file = tmp_path / "warning.log"
    log_file.write_text("WARNING: Disk space is low", encoding="utf-8")

    result = analyze_log_file(log_file)

    assert result["suspicious_events"][0]["severity"] == "low"


def test_error_has_medium_severity(tmp_path):
    log_file = tmp_path / "error.log"
    log_file.write_text("ERROR: Connection failed", encoding="utf-8")

    result = analyze_log_file(log_file)

    assert result["suspicious_events"][0]["severity"] == "medium"


def test_critical_has_critical_severity(tmp_path):
    log_file = tmp_path / "critical.log"
    log_file.write_text("CRITICAL: Service unavailable", encoding="utf-8")

    result = analyze_log_file(log_file)

    assert result["suspicious_events"][0]["severity"] == "critical"


def test_unknown_event_type_has_unknown_severity():
    from threatlens_ai.log_analyzer import get_event_severity

    assert get_event_severity("unexpected_event") == "unknown"


def test_default_maximum_log_file_size_is_50_mib():
    from threatlens_ai.log_analyzer import MAX_LOG_FILE_SIZE_BYTES

    assert MAX_LOG_FILE_SIZE_BYTES == 50 * 1024 * 1024


def test_log_file_within_custom_size_limit_is_analyzed(tmp_path):
    log_file = tmp_path / "auth.log"
    content = "Failed password for admin from 192.0.2.10\n"
    log_file.write_text(content, encoding="utf-8")

    report = analyze_log_file(
        str(log_file),
        max_file_size_bytes=log_file.stat().st_size,
    )

    assert report["failed_login_count"] == 1


def test_log_file_exceeding_custom_size_limit_is_rejected(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text("A" * 101, encoding="utf-8")

    with pytest.raises(ValueError, match="maximum allowed size"):
        analyze_log_file(
            str(log_file),
            max_file_size_bytes=100,
        )


def test_invalid_maximum_log_file_size_is_rejected(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text("Normal log entry\n", encoding="utf-8")

    for invalid_size in (0, -1, 2.5, True):
        with pytest.raises(ValueError, match="positive integer"):
            analyze_log_file(
                str(log_file),
                max_file_size_bytes=invalid_size,
            )


def test_log_file_exactly_at_size_limit_is_accepted(tmp_path):
    log_file = tmp_path / "auth.log"
    content = "Normal log entry\n"
    log_file.write_text(content, encoding="utf-8")

    report = analyze_log_file(
        str(log_file),
        max_file_size_bytes=log_file.stat().st_size,
    )

    assert report["total_lines"] == 1


def test_default_maximum_log_line_size_is_64_kib():
    from threatlens_ai.log_analyzer import MAX_LOG_LINE_SIZE_BYTES

    assert MAX_LOG_LINE_SIZE_BYTES == 64 * 1024


def test_log_line_within_custom_size_limit_is_analyzed(tmp_path):
    log_file = tmp_path / "auth.log"
    content = "Failed password " + ("A" * 100)
    log_file.write_text(content + "\n", encoding="utf-8")

    report = analyze_log_file(
        str(log_file),
        max_line_size_bytes=log_file.stat().st_size,
    )

    assert report["failed_login_count"] == 1


def test_log_line_exceeding_custom_size_limit_is_rejected(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text("A" * 101 + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match="line 1"):
        analyze_log_file(
            str(log_file),
            max_line_size_bytes=100,
        )


def test_invalid_maximum_log_line_size_is_rejected(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text("Normal log entry\n", encoding="utf-8")

    for invalid_size in (0, -1, 2.5, True):
        with pytest.raises(ValueError, match="positive integer"):
            analyze_log_file(
                str(log_file),
                max_line_size_bytes=invalid_size,
            )


def test_multibyte_utf8_line_size_is_enforced(tmp_path):
    log_file = tmp_path / "unicode.log"
    log_file.write_text("é" * 51 + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match="line 1"):
        analyze_log_file(
            str(log_file),
            max_line_size_bytes=100,
        )


def test_crlf_log_lines_are_analyzed_correctly(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_bytes(
        b"Failed password for user\r\n"
        b"Accepted password for user\r\n"
    )

    report = analyze_log_file(str(log_file))

    assert report["total_lines"] == 2
    assert report["failed_login_count"] == 1


def test_final_log_line_without_newline_is_analyzed(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_bytes(b"Failed password for user")

    report = analyze_log_file(str(log_file))

    assert report["total_lines"] == 1
    assert report["failed_login_count"] == 1

def test_cr_only_log_lines_are_analyzed_correctly(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_bytes(
        b"Failed password for user\r"
        b"Accepted password for user\r"
    )

    report = analyze_log_file(str(log_file))

    assert report["total_lines"] == 2
    assert report["failed_login_count"] == 1


def test_log_file_growing_during_read_is_rejected(tmp_path, monkeypatch):
    log_file = tmp_path / "auth.log"
    log_file.write_bytes(b"Normal log entry\n")

    original_open = type(log_file).open

    def growing_open(self, *args, **kwargs):
        handle = original_open(self, *args, **kwargs)

        if self == log_file and args and args[0] == "rb":
            # Simulate another process appending data after the size check.
            with original_open(self, "ab") as append_handle:
                append_handle.write(b"Extra data beyond the limit\n")

        return handle

    monkeypatch.setattr(type(log_file), "open", growing_open)

    with pytest.raises(ValueError, match="maximum allowed size"):
        analyze_log_file(
            str(log_file),
            max_file_size_bytes=log_file.stat().st_size,
        )

def test_crlf_split_across_read_chunks_is_analyzed_correctly(tmp_path):
    log_file = tmp_path / "auth.log"

    # Place CR at byte 8192 so LF is read in the next 8 KiB chunk.
    log_file.write_bytes(
        (b"A" * 8191)
        + b"\r\n"
        + b"Failed password for user\r\n"
    )

    report = analyze_log_file(str(log_file))

    assert report["total_lines"] == 2
    assert report["failed_login_count"] == 1


def test_default_maximum_log_events_is_100000():
    from threatlens_ai.log_analyzer import MAX_LOG_EVENTS

    assert MAX_LOG_EVENTS == 100_000


def test_log_with_exactly_100000_events_is_accepted(tmp_path):
    log_file = tmp_path / "maximum_events.log"

    # Generate exactly the default maximum number of warning events.
    log_file.write_text(
        "WARNING: Test event\n" * 100_000,
        encoding="utf-8",
    )

    report = analyze_log_file(str(log_file))

    assert len(report["suspicious_events"]) == 100_000
    assert report["warning_count"] == 100_000


def test_log_exceeding_100000_events_is_rejected(tmp_path):
    log_file = tmp_path / "excessive_events.log"

    # Generate one event more than the default maximum.
    log_file.write_text(
        "WARNING: Test event\n" * 100_001,
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="maximum allowed event count"):
        analyze_log_file(str(log_file))



def test_custom_maximum_event_limit_is_enforced(tmp_path):
    log_file = tmp_path / "custom_events.log"

    log_file.write_text(
        "WARNING: First event\n"
        "WARNING: Second event\n"
        "WARNING: Third event\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="maximum allowed event count"):
        analyze_log_file(
            str(log_file),
            max_events=2,
        )


def test_invalid_maximum_event_limit_is_rejected(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text("WARNING: Test event\n", encoding="utf-8")

    for invalid_limit in (0, -1, 2.5, True):
        with pytest.raises(ValueError, match="positive integer"):
            analyze_log_file(
                str(log_file),
                max_events=invalid_limit,
            )


def test_invalid_utf8_bytes_are_replaced_without_failing_analysis(tmp_path):
    log_file = tmp_path / "invalid_utf8.log"

    # Include an invalid UTF-8 byte in an otherwise recognizable log entry.
    log_file.write_bytes(
        b"Failed password for test-user \xff\n"
    )

    report = analyze_log_file(str(log_file))

    # Invalid bytes should be replaced, not crash the analysis.
    assert report["failed_login_count"] == 1
    assert len(report["suspicious_events"]) == 1
    assert "\ufffd" in report["suspicious_events"][0]["message"]
