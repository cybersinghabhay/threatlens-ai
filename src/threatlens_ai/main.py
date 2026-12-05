
import platform
import unicodedata

from threatlens_ai.directory_integrity import (
    compare_directory_with_baseline,
    save_directory_baseline,
)
from threatlens_ai.directory_report import (
    export_directory_integrity_report,
    generate_directory_integrity_report,
)
from threatlens_ai.file_integrity import save_baseline
from threatlens_ai.integrity_report import (
    export_integrity_report,
    generate_integrity_report,
)
from threatlens_ai.log_report import (
    export_log_report,
    generate_log_report,
)
from threatlens_ai.finding_explainer import explain_finding

from threatlens_ai.ai.analyzer import AIAnalyzer
from threatlens_ai.ai.factory import create_ai_provider


# Escape terminal control characters without changing the original evidence.
_TERMINAL_BIDI_CONTROLS = {
    "\u061c",
    "\u200e",
    "\u200f",
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",
    "\u2066",
    "\u2067",
    "\u2068",
    "\u2069",
}


def _safe_terminal_text(value):
    """Make terminal control characters visible instead of executing them."""

    safe_chars = []

    for char in str(value):
        category = unicodedata.category(char)

        if (
            (category == "Cc" and char != "\n")
            or category in {"Zl", "Zp"}
            or char in _TERMINAL_BIDI_CONTROLS
        ):
            codepoint = ord(char)

            if codepoint <= 0xFF:
                safe_chars.append(f"\\x{codepoint:02x}")
            elif codepoint <= 0xFFFF:
                safe_chars.append(f"\\u{codepoint:04x}")
            else:
                safe_chars.append(f"\\U{codepoint:08x}")
        else:
            safe_chars.append(char)

    return "".join(safe_chars)


def main():
    """Run the ThreatLens AI command-line interface."""

    print("=" * 45)
    print("          ThreatLens AI")
    print("      Cybersecurity Utility Toolkit")
    print("=" * 45)
    print(f"Operating system: {platform.system()}")

    while True:
        print("\nChoose an option:")
        print("1. Save file integrity baseline")
        print("2. Generate file integrity report")
        print("3. Export integrity report to JSON")
        print("4. Exit")
        print("5. Save directory integrity baseline")
        print("6. Compare directory against baseline")
        print("7. Generate directory integrity report")
        print("8. Export directory integrity report to JSON")
        print("9. Analyze a security log file")
        print("10. Export security log analysis report to JSON")
        print("11. Explain a security finding")
        print("12. Analyze a security log with Local AI")

        try:
            # Keep menu input inside the handler so interruptions are handled.
            choice = input("\nEnter your choice (1-12): ").strip()

            if choice == "1":
                file_path = input("Enter file path: ").strip()
                baseline_path = input(
                    "Enter baseline path (default: baseline.json): "
                ).strip() or "baseline.json"

                file_hash = save_baseline(file_path, baseline_path)

                print("\nFile baseline saved successfully.")
                print(f"SHA-256: {file_hash}")

            elif choice == "2":
                file_path = input("Enter file path: ").strip()
                baseline_path = input(
                    "Enter baseline path (default: baseline.json): "
                ).strip() or "baseline.json"

                report = generate_integrity_report(
                    file_path,
                    baseline_path,
                )

                print("\nFile Integrity Report")
                print("-" * 30)

                for key, value in report.items():
                    # Sanitize the complete representation, including nested paths.
                    print(_safe_terminal_text(f"{key}: {value}"))

            elif choice == "3":
                file_path = input("Enter file path: ").strip()
                baseline_path = input(
                    "Enter baseline path (default: baseline.json): "
                ).strip() or "baseline.json"
                output_path = input(
                    "Enter report output path "
                    "(default: integrity_report.json): "
                ).strip() or "integrity_report.json"

                report = generate_integrity_report(
                    file_path,
                    baseline_path,
                )
                saved_path = export_integrity_report(
                    report,
                    output_path,
                )

                print("\nIntegrity report exported successfully.")
                print(
                    f"Report saved to: {_safe_terminal_text(saved_path)}"
                )

            elif choice == "4":
                print("Thank you for using ThreatLens AI.")
                break

            elif choice == "5":
                directory_path = input(
                    "Enter directory path to monitor: "
                ).strip()
                baseline_path = input(
                    "Enter baseline output path "
                    "(default: directory_baseline.json): "
                ).strip() or "directory_baseline.json"

                hashes = save_directory_baseline(
                    directory_path,
                    baseline_path,
                )

                print("\nDirectory baseline saved successfully.")
                print(f"Files scanned: {len(hashes)}")
                print(
                    f"Baseline saved to: {_safe_terminal_text(baseline_path)}"
                )

            elif choice == "6":
                directory_path = input(
                    "Enter directory path to compare: "
                ).strip()
                baseline_path = input(
                    "Enter baseline path "
                    "(default: directory_baseline.json): "
                ).strip() or "directory_baseline.json"

                changes = compare_directory_with_baseline(
                    directory_path,
                    baseline_path,
                )

                print("\nDirectory Integrity Results")
                print("=" * 35)

                for change_type in ("added", "modified", "deleted"):
                    files = changes[change_type]
                    print(f"\n{change_type.upper()} ({len(files)}):")

                    if files:
                        for file_path in files:
                            print(
                                f"  - {_safe_terminal_text(file_path)}"
                            )
                    else:
                        print("  None")

                total_changes = sum(
                    len(files) for files in changes.values()
                )

                if total_changes == 0:
                    print("\nNo changes detected.")
                else:
                    print(f"\nTotal detected changes: {total_changes}")

            elif choice in ("7", "8"):
                directory_path = input(
                    "Enter directory path to report on: "
                ).strip()
                baseline_path = input(
                    "Enter baseline path "
                    "(default: directory_baseline.json): "
                ).strip() or "directory_baseline.json"

                report = generate_directory_integrity_report(
                    directory_path,
                    baseline_path,
                )

                if choice == "7":
                    print("\nDirectory Integrity Report")
                    print("=" * 35)

                    print(
                        f"Directory: "
                        f"{_safe_terminal_text(report['directory_path'])}"
                    )
                    print(
                        f"Checked at (UTC): "
                        f"{_safe_terminal_text(report['checked_at_utc'])}"
                    )
                    print(f"Status: {report['status']}")
                    print(f"Total changes: {report['total_changes']}")
                    print("\nSummary:")

                    for change_type, count in report["summary"].items():
                        print(
                            f"  {change_type.capitalize()}: {count}"
                        )

                    for change_type, files in report["changes"].items():
                        print(f"\n{change_type.upper()}:")

                        if files:
                            for file_path in files:
                                print(
                                    f"  - {_safe_terminal_text(file_path)}"
                                )
                        else:
                            print("  None")

                else:
                    output_path = input(
                        "Enter report output path "
                        "(default: directory_integrity_report.json): "
                    ).strip() or "directory_integrity_report.json"

                    saved_path = export_directory_integrity_report(
                        report,
                        output_path,
                    )

                    print("\nDirectory integrity report exported.")
                    print(f"Status: {report['status']}")
                    print(f"Total changes: {report['total_changes']}")
                    print(
                        f"Report saved to: {_safe_terminal_text(saved_path)}"
                    )

            elif choice in ("9", "10"):
                log_path = input(
                    "Enter security log file path: "
                ).strip()

                threshold_input = input(
                    "Failed-login alert threshold (default: 5): "
                ).strip()

                threshold = (
                    int(threshold_input)
                    if threshold_input
                    else 5
                )

                report = generate_log_report(
                    log_path,
                    failed_login_threshold=threshold,
                )

                if choice == "9":
                    print("\nSecurity Log Analysis Report")
                    print("=" * 35)
                    print(
                        f"Log file: "
                        f"{_safe_terminal_text(report['file_path'])}"
                    )
                    print(
                        f"Generated at (UTC): "
                        f"{_safe_terminal_text(report['generated_at_utc'])}"
                    )

                    print("\nSummary:")
                    for key, value in report["summary"].items():
                        print(
                            f"  {key.replace('_', ' ').capitalize()}: "
                            f"{value}"
                        )

                    print("\nSource IP counts:")
                    if report["source_ip_counts"]:
                        for ip_address, count in (
                            report["source_ip_counts"].items()
                        ):
                            print(
                                f"  {_safe_terminal_text(ip_address)}: "
                                f"{count}"
                            )
                    else:
                        print(
                            "  No source IPs found in failed-login events."
                        )

                    print("\nRepeated Failed-Login Alerts:")
                    repeated_ips = report[
                        "repeated_failed_login_ips"
                    ]

                    if repeated_ips:
                        for finding in repeated_ips:
                            print(
                                f"  [{_safe_terminal_text(finding['severity']).upper()}] "
                                f"{_safe_terminal_text(finding['ip_address'])}: "
                                f"{finding['failed_login_count']} "
                                "failed-login entries"
                            )
                    else:
                        print(
                            "  No IP addresses reached the configured "
                            "failed-login threshold."
                        )

                    print("\nSuspicious events:")
                    if report["suspicious_events"]:
                        for event in report["suspicious_events"]:
                            print(
                                f"  Line {event['line_number']}: "
                                f"{_safe_terminal_text(event['event_type'])} - "
                                f"{_safe_terminal_text(event['message'])}"
                            )
                    else:
                        print("  No suspicious events detected.")

                    print(
                        "\nNote: These are rule-based indicators, "
                        "not proof of an attack."
                    )

                else:
                    output_path = input(
                        "Enter report output path "
                        "(default: security_log_report.json): "
                    ).strip() or "security_log_report.json"

                    saved_path = export_log_report(
                        report,
                        output_path,
                    )

                    print("\nSecurity log report exported successfully.")
                    print(
                        "Failed login events: "
                        f"{report['summary']['failed_login_count']}"
                    )
                    print(
                        "Repeated failed-login IPs: "
                        f"{report['summary']['repeated_failed_login_ip_count']}"
                    )
                    print(
                        f"Report saved to: {_safe_terminal_text(saved_path)}"
                    )

            elif choice == "11":
                print("\nExplain a Security Finding")
                print("-" * 35)
                print("1. Repeated failed login")
                print("2. File modified")
                print("3. Other / unknown event")

                event_choice = input("Choose an event type (1-3): ").strip()

                event_types = {
                    "1": "repeated_failed_login",
                    "2": "file_modified",
                    "3": "unknown_event",
                }

                event_type = event_types.get(event_choice)

                if event_type is None:
                    print("Invalid event type selection.")
                else:
                    severity = input(
                        "Enter severity (low/medium/high/unknown): "
                    ).strip().lower() or "unknown"

                    finding = {
                        "event_type": event_type,
                        "severity": severity,
                    }

                    explanation = explain_finding(finding)

                    print("\nFinding Explanation")
                    print("-" * 35)
                    print(f"Event type: {explanation['event_type']}")
                    print(
                        f"Severity: {_safe_terminal_text(explanation['severity'])}"
                    )
                    print(
                        "Explanation: "
                        f"{_safe_terminal_text(explanation['explanation'])}"
                    )
                    print(
                        "Recommended action: "
                        f"{_safe_terminal_text(explanation['recommended_action'])}"
                    )
                    print(
                        f"AI-generated: {explanation['is_ai_generated']}"
                    )

            elif choice == "12":
                print("\nSecurity Log Analysis with Local AI")
                print("=" * 40)

                log_path = input(
                    "Enter security log file path: "
                ).strip()

                threshold_input = input(
                    "Failed-login alert threshold (default: 5): "
                ).strip()

                threshold = (
                    int(threshold_input)
                    if threshold_input
                    else 5
                )

                # Connect through the Windows loopback port forwarded to Kali.
                provider = create_ai_provider(
                    provider_type="local",
                    endpoint="http://127.0.0.1:18080/v1/chat/completions",
                    model="gemma-3-1b-it",
                    timeout=120,
                )

                ai_analyzer = AIAnalyzer(provider)

                report = generate_log_report(
                    log_path,
                    failed_login_threshold=threshold,
                    ai_analyzer=ai_analyzer,
                )

                print("\nDeterministic Security Analysis")
                print("-" * 40)
                print(
                    "Failed login events: "
                    f"{report['summary']['failed_login_count']}"
                )
                print(
                    "Repeated failed-login IPs: "
                    f"{report['summary']['repeated_failed_login_ip_count']}"
                )

                print("\nLocal AI Analysis")
                print("-" * 40)

                ai_result = report["ai_analysis"]

                print(f"Status: {ai_result['status']}")

                if ai_result["ai_analysis"]:
                    print(
                        _safe_terminal_text(ai_result["ai_analysis"])
                    )
                elif ai_result["error"]:
                    print(_safe_terminal_text(ai_result["error"]))
                else:
                    print("No findings required AI explanation.")

                print(
                    "\nNote: AI provides an explanation of detected "
                    "indicators. Rule-based analysis remains the source "
                    "of the security findings."
                )

            else:
                print(
                    "Invalid choice. Please enter a number from 1 to 12."
                )

        except EOFError:
            print("\nInput stream closed. Exiting ThreatLens AI.")
            break

        except (OSError, ValueError, KeyError) as error:
            print(
                f"\nError: {_safe_terminal_text(error)}"
            )

        except KeyboardInterrupt:
            print("\nOperation cancelled by user.")


if __name__ == "__main__":
    main()
