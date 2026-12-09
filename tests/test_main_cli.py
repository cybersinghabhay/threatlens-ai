
"""Tests for the ThreatLens AI command-line interface."""

from threatlens_ai import main as main_module


def test_cli_displays_local_ai_option_and_exits(monkeypatch, capsys):
    """Verify that option 12 appears and option 4 exits the CLI."""

    # Simulate the user selecting option 4.
    inputs = iter(["4"])
    monkeypatch.setattr("builtins.input", lambda _: next(inputs))

    main_module.main()

    output = capsys.readouterr().out

    assert "12. Analyze a security log with Local AI" in output
    assert "Thank you for using ThreatLens AI." in output


def test_cli_local_ai_success(monkeypatch, capsys):
    """Verify that the CLI displays a successful local AI explanation."""

    # Supply a synthetic report without reading a real security log.
    mock_report = {
        "summary": {
            "failed_login_count": 8,
            "repeated_failed_login_ip_count": 1,
        },
        "ai_analysis": {
            "status": "success",
            "ai_analysis": "Repeated login failures deserve investigation.",
            "error": None,
        },
    }

    # Fake provider and analyzer prevent a real AI server connection.
    class MockProvider:
        pass

    class MockAIAnalyzer:
        def __init__(self, provider):
            self.provider = provider

    monkeypatch.setattr(
        main_module,
        "create_ai_provider",
        lambda **kwargs: MockProvider(),
    )
    monkeypatch.setattr(
        main_module,
        "AIAnalyzer",
        MockAIAnalyzer,
    )
    monkeypatch.setattr(
        main_module,
        "generate_log_report",
        lambda *args, **kwargs: mock_report,
    )

    # Simulate selecting option 12 and then exiting.
    inputs = iter(["12", "synthetic_security.log", "5", "4"])
    monkeypatch.setattr("builtins.input", lambda _: next(inputs))

    main_module.main()

    output = capsys.readouterr().out

    assert "Deterministic Security Analysis" in output
    assert "Failed login events: 8" in output
    assert "Local AI Analysis" in output
    assert "Status: success" in output
    assert "Repeated login failures deserve investigation." in output


def test_cli_local_ai_unavailable_preserves_report(monkeypatch, capsys):
    """Verify that AI failure does not remove deterministic results."""

    # Simulate an unavailable AI service while retaining rule-based results.
    mock_report = {
        "summary": {
            "failed_login_count": 8,
            "repeated_failed_login_ip_count": 1,
        },
        "ai_analysis": {
            "status": "unavailable",
            "ai_analysis": None,
            "error": "Local AI server is unavailable.",
        },
    }

    class MockProvider:
        pass

    class MockAIAnalyzer:
        def __init__(self, provider):
            self.provider = provider

    monkeypatch.setattr(
        main_module,
        "create_ai_provider",
        lambda **kwargs: MockProvider(),
    )
    monkeypatch.setattr(
        main_module,
        "AIAnalyzer",
        MockAIAnalyzer,
    )
    monkeypatch.setattr(
        main_module,
        "generate_log_report",
        lambda *args, **kwargs: mock_report,
    )

    # Simulate selecting option 12 and then exiting.
    inputs = iter(["12", "synthetic_security.log", "5", "4"])
    monkeypatch.setattr("builtins.input", lambda _: next(inputs))

    main_module.main()

    output = capsys.readouterr().out

    assert "Failed login events: 8" in output
    assert "Repeated failed-login IPs: 1" in output
    assert "Status: unavailable" in output
    assert "Local AI server is unavailable." in output




def test_safe_terminal_text_escapes_control_characters():
    """Verify that terminal control characters are displayed safely."""

    unsafe_text = "Warning:\x1b[31m RED\x1b[0m\tHidden"
    result = main_module._safe_terminal_text(unsafe_text)

    assert result == (
        "Warning:\\x1b[31m RED\\x1b[0m\\x09Hidden"
    )




def test_safe_terminal_text_escapes_bidirectional_controls():
    """Verify that bidirectional controls cannot disguise terminal text."""

    unsafe_text = "Finding:\u202eexe.txt"
    result = main_module._safe_terminal_text(unsafe_text)

    assert result == "Finding:\\u202eexe.txt"




def test_safe_terminal_text_preserves_normal_unicode_and_newlines():
    """Verify that readable multilingual text and line breaks remain intact."""

    normal_text = "Security alert: नमस्ते 🔐\nInvestigation required."

    assert main_module._safe_terminal_text(normal_text) == normal_text




def test_cli_log_report_escapes_terminal_control_characters(
    monkeypatch,
    capsys,
):
    """Verify that untrusted log messages are safely displayed."""

    mock_report = {
        "file_path": "synthetic_security.log",
        "generated_at_utc": "2026-12-04T12:00:00Z",
        "summary": {
            "failed_login_count": 1,
        },
        "source_ip_counts": {},
        "repeated_failed_login_ips": [],
        "suspicious_events": [
            {
                "line_number": 1,
                "event_type": "failed_login",
                "message": "Login failed:\x1b[31m ALERT\x1b[0m",
            }
        ],
    }

    monkeypatch.setattr(
        main_module,
        "generate_log_report",
        lambda *args, **kwargs: mock_report,
    )

    inputs = iter(["9", "synthetic_security.log", "", "4"])
    monkeypatch.setattr("builtins.input", lambda _: next(inputs))

    main_module.main()

    output = capsys.readouterr().out

    assert "Login failed:\\x1b[31m ALERT\\x1b[0m" in output
    assert "Login failed:\x1b[31m ALERT\x1b[0m" not in output


def test_cli_file_report_escapes_terminal_control_characters(
    monkeypatch,
    capsys,
):
    """Verify that nested file-report values cannot inject terminal controls."""

    mock_report = {
        "status": "modified",
        "file_path": "sample.txt\x1b[31m",
        "changes": {
            "added": ["new_file.txt"],
        },
    }

    monkeypatch.setattr(
        main_module,
        "generate_integrity_report",
        lambda *args, **kwargs: mock_report,
    )

    inputs = iter(["2", "synthetic.txt", "baseline.json", "4"])
    monkeypatch.setattr("builtins.input", lambda _: next(inputs))

    main_module.main()

    output = capsys.readouterr().out

    assert "file_path: sample.txt\\x1b[31m" in output
    assert "file_path: sample.txt\x1b[31m" not in output


def test_cli_directory_comparison_escapes_terminal_control_characters(
    monkeypatch,
    capsys,
):
    """Verify that changed file paths cannot inject terminal controls."""

    mock_changes = {
        "added": ["new_file.txt\x1b[31m"],
        "modified": [],
        "deleted": [],
    }

    monkeypatch.setattr(
        main_module,
        "compare_directory_with_baseline",
        lambda *args, **kwargs: mock_changes,
    )

    inputs = iter(["6", "synthetic_directory", "baseline.json", "4"])
    monkeypatch.setattr("builtins.input", lambda _: next(inputs))

    main_module.main()

    output = capsys.readouterr().out

    assert "new_file.txt\\x1b[31m" in output
    assert "new_file.txt\x1b[31m" not in output


def test_cli_exits_cleanly_when_input_stream_closes(monkeypatch, capsys):
    """Verify that EOFError exits the CLI without a traceback."""

    def raise_eof(_prompt):
        raise EOFError

    monkeypatch.setattr("builtins.input", raise_eof)

    main_module.main()

    output = capsys.readouterr().out

    assert "Input stream closed. Exiting ThreatLens AI." in output
    assert "Traceback" not in output


def test_cli_recovers_from_keyboard_interrupt_at_menu(monkeypatch, capsys):
    """Verify that Ctrl+C returns the user to the menu."""

    responses = iter(["4"])
    interrupted = False

    def mock_input(_prompt):
        nonlocal interrupted

        if not interrupted:
            interrupted = True
            raise KeyboardInterrupt

        return next(responses)

    monkeypatch.setattr("builtins.input", mock_input)

    main_module.main()

    output = capsys.readouterr().out

    assert "Operation cancelled by user." in output
    assert "Thank you for using ThreatLens AI." in output


def test_cli_file_integrity_workflow_end_to_end(tmp_path, monkeypatch, capsys):
    """Verify baseline creation, integrity reporting, and JSON export through the CLI."""

    import json

    # Keep all test files inside pytest's temporary directory.
    sample = tmp_path / "sample.txt"
    baseline = tmp_path / "baseline.json"
    report_file = tmp_path / "integrity_report.json"

    sample.write_text("ThreatLens synthetic test data", encoding="utf-8")

    # Simulate a complete user session: create baseline, view report,
    # export report, and exit.
    inputs = iter([
        "1", str(sample), str(baseline),
        "2", str(sample), str(baseline),
        "3", str(sample), str(baseline), str(report_file),
        "4",
    ])
    monkeypatch.setattr("builtins.input", lambda _: next(inputs))

    main_module.main()

    output = capsys.readouterr().out

    # Confirm that the CLI created both files and exported a valid report.
    assert baseline.is_file()
    assert report_file.is_file()

    exported_report = json.loads(report_file.read_text(encoding="utf-8"))

    assert exported_report["status"] == "INTEGRITY OK: No changes detected."
    assert exported_report["expected_sha256"] == exported_report["current_sha256"]
    assert "INTEGRITY OK: No changes detected." in output
    assert "Thank you for using ThreatLens AI." in output


def test_cli_directory_integrity_workflow_end_to_end(
    tmp_path, monkeypatch, capsys
):
    """Verify directory baseline, comparison, and JSON export through the CLI."""

    import json

    # Create an isolated directory containing synthetic test data.
    monitored_dir = tmp_path / "monitored"
    monitored_dir.mkdir()

    (monitored_dir / "example.txt").write_text(
        "Original content",
        encoding="utf-8",
    )

    baseline = tmp_path / "directory_baseline.json"
    report_file = tmp_path / "directory_report.json"

    # Simulate the complete directory workflow.
    inputs = iter([
        "5", str(monitored_dir), str(baseline),
        "6", str(monitored_dir), str(baseline),
        "8", str(monitored_dir), str(baseline), str(report_file),
        "4",
    ])
    monkeypatch.setattr("builtins.input", lambda _: next(inputs))

    main_module.main()

    output = capsys.readouterr().out

    assert baseline.is_file()
    assert report_file.is_file()

    exported_report = json.loads(
        report_file.read_text(encoding="utf-8")
    )

    assert exported_report["status"] == "NO CHANGES DETECTED"
    assert exported_report["total_changes"] == 0
    assert "Thank you for using ThreatLens AI." in output


def test_cli_security_log_workflow_end_to_end(
    tmp_path, monkeypatch, capsys
):
    """Verify security-log analysis and JSON export through the CLI."""

    import json

    # Use synthetic log entries and a documentation-only IP address.
    log_file = tmp_path / "synthetic_security.log"
    report_file = tmp_path / "security_report.json"

    log_file.write_text(
        "2026-10-20 09:00:00 Failed password for admin from 192.0.2.10\n"
        "2026-10-20 10:00:00 WARNING: unusual activity\n"
        "2026-10-20 11:00:00 ERROR: service unavailable\n",
        encoding="utf-8",
    )

    # Select log analysis, export its JSON report, and exit.
    inputs = iter([
        "9", str(log_file), "1",
        "10", str(log_file), "1", str(report_file),
        "4",
    ])
    monkeypatch.setattr("builtins.input", lambda _: next(inputs))

    main_module.main()

    output = capsys.readouterr().out

    assert report_file.is_file()

    exported_report = json.loads(
        report_file.read_text(encoding="utf-8")
    )

    assert exported_report["report_type"] == "security_log_analysis"
    assert exported_report["summary"]["failed_login_count"] == 1
    assert exported_report["summary"]["warning_count"] == 1
    assert exported_report["summary"]["error_count"] == 1
    assert "Thank you for using ThreatLens AI." in output
