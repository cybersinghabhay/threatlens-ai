
import re
from collections import Counter
from datetime import datetime
from pathlib import Path

from .ip_intelligence import classify_ip_address


# Maximum accepted security log size (50 MiB).
# This prevents the analyzer from processing excessively large input files.
MAX_LOG_FILE_SIZE_BYTES = 50 * 1024 * 1024

# Maximum accepted security log line size (64 KiB).
# This prevents a single unusually long line from consuming excessive memory.
MAX_LOG_LINE_SIZE_BYTES = 64 * 1024

# Maximum number of detected events retained during one log analysis.
# This prevents event collections from growing without an application limit.
MAX_LOG_EVENTS = 100_000

# Read log files in small chunks instead of loading the entire file into memory.
# This also allows us to enforce the file-size limit while reading.
LOG_READ_CHUNK_SIZE_BYTES = 8192


def _iter_bounded_log_lines(
    log_file,
    max_file_size_bytes: int,
    max_line_size_bytes: int,
):
    """
    Read a binary log file and yield numbered lines within configured limits.

    Security protections:
    - Enforces the maximum file size while reading.
    - Enforces the maximum individual line size in bytes.
    - Supports LF, CRLF, and CR line endings.
    - Handles line endings split across separate read chunks.
    - Preserves a final line even when it has no newline terminator.

    Binary reading is intentional: measuring encoded bytes is more reliable
    than measuring decoded characters, especially with multibyte UTF-8 text.

    Raises ValueError if either configured size limit is exceeded.
    """

    # Total number of bytes read from the file so far.
    # This is checked independently of the initial file-size check because
    # another process could append data after that initial check.
    bytes_read = 0

    # Start line numbering at 1 to match normal text-editor line numbering.
    line_number = 1

    # Accumulate bytes for the current line until its line ending is found.
    # A bytearray allows efficient appending without repeatedly creating
    # new immutable bytes objects.
    line_buffer = bytearray()

    # Remember when a CR (carriage return) has been encountered.
    # We cannot immediately decide whether it ends a line because CRLF
    # uses two bytes and the LF may arrive in the next read chunk.
    pending_cr = False

    while True:
        # Calculate how many bytes remain under the configured file limit.
        remaining_bytes = max_file_size_bytes - bytes_read

        # Read at most one byte beyond the remaining limit.
        # That extra byte allows us to detect a file that grows while reading.
        # The normal chunk size keeps individual read operations bounded.
        chunk = log_file.read(
            min(LOG_READ_CHUNK_SIZE_BYTES, remaining_bytes + 1)
        )

        # An empty read means the current file stream has reached EOF.
        if not chunk:
            break

        # Count every byte read, including line-ending bytes.
        bytes_read += len(chunk)

        # Reject the file if it has grown beyond the configured limit.
        # Do not silently stop reading or analyze only a partial file.
        if bytes_read > max_file_size_bytes:
            raise ValueError(
                f"Log file exceeds the maximum allowed size "
                f"of {max_file_size_bytes} bytes."
            )

        # Process the chunk one byte at a time so line boundaries can be
        # recognized correctly even when they occur between two chunks.
        for byte in chunk:

            # A CR was found in the previous iteration.
            # Check whether the current byte completes a CRLF sequence.
            if pending_cr:

                if byte == 10:
                    # Current byte is LF, so the previous CR and this LF
                    # together form one Windows-style CRLF line ending.
                    line_buffer.append(byte)

                    # Include both CR and LF when enforcing the line limit.
                    if len(line_buffer) > max_line_size_bytes:
                        raise ValueError(
                            f"Log line {line_number} exceeds the maximum "
                            f"allowed size of {max_line_size_bytes} bytes."
                        )

                    # The complete line is ready for the caller to analyze.
                    yield line_number, bytes(line_buffer)

                    line_number += 1
                    line_buffer.clear()
                    pending_cr = False

                    # LF has already been processed as part of CRLF.
                    # Continue with the next byte to avoid processing it twice.
                    continue

                # The previous CR was not followed by LF.
                # Therefore, it represents a standalone CR line ending.
                yield line_number, bytes(line_buffer)

                line_number += 1
                line_buffer.clear()
                pending_cr = False

                # Do not discard the current byte.
                # It belongs to the next line and is processed below.

            # Add the current byte to the active line.
            line_buffer.append(byte)

            # Enforce the individual line limit as bytes are accumulated.
            # This prevents an oversized line from growing indefinitely.
            if len(line_buffer) > max_line_size_bytes:
                raise ValueError(
                    f"Log line {line_number} exceeds the maximum "
                    f"allowed size of {max_line_size_bytes} bytes."
                )

            if byte == 13:
                # CR may be a complete line ending or the first half of CRLF.
                # Wait for the next byte before deciding.
                pending_cr = True

            elif byte == 10:
                # LF on its own is a complete Unix-style line ending.
                yield line_number, bytes(line_buffer)

                line_number += 1
                line_buffer.clear()

    # The file may end without a newline character.
    # Preserve the remaining bytes as the final line rather than discarding
    # potentially important security evidence.
    if line_buffer:
        yield line_number, bytes(line_buffer)


# Common log messages that may indicate failed authentication.
FAILED_LOGIN_PATTERNS = [
    re.compile(r"failed password", re.IGNORECASE),
    re.compile(r"authentication failure", re.IGNORECASE),
    re.compile(r"failed login", re.IGNORECASE),
    re.compile(r"invalid user", re.IGNORECASE),
]

# Common log messages indicating successful authentication.
SUCCESSFUL_LOGIN_PATTERNS = [
    re.compile(r"\baccepted password for\b", re.IGNORECASE),
]

# Match IPv4- and IPv6-shaped candidates.
# Candidates are validated separately using ipaddress-based classification.
IP_ADDRESS_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_.:])"
    r"(?:"
    r"(?:\d{1,3}\.){3}\d{1,3}"
    r"|"
    r"[0-9A-Fa-f]*:[0-9A-Fa-f:.]+"
    r")"
    r"(?![A-Za-z0-9_.:])"
)

# Recognize YYYY-MM-DD HH:MM:SS timestamps.
TIMESTAMP_PATTERN = re.compile(
    r"\b\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\b"
)

# Initial rule-based severity for individual log events.
EVENT_SEVERITY = {
    "failed_login": "informational",
    "successful_login": "informational",
    "warning": "low",
    "error": "medium",
    "critical": "critical",
}


def get_event_severity(event_type: str) -> str:
    """Return the configured severity for an event type."""

    return EVENT_SEVERITY.get(event_type, "unknown")


def extract_ip_addresses(log_line: str) -> list:
    """Extract and validate unique IPv4 and IPv6 addresses."""

    extracted_ips = []

    for candidate in IP_ADDRESS_PATTERN.findall(log_line):
        result = classify_ip_address(candidate)

        # Keep only valid addresses and avoid duplicate entries.
        if result["valid"] and candidate not in extracted_ips:
            extracted_ips.append(candidate)

    return extracted_ips


def enrich_event_with_ip(event: dict, log_line: str) -> dict:
    """Add IP address and IP intelligence information to an event."""

    ip_addresses = extract_ip_addresses(log_line)

    # Use the first extracted address as the event's primary source IP.
    source_ip = ip_addresses[0] if ip_addresses else None

    event["source_ip"] = source_ip
    event["ip_intelligence"] = (
        classify_ip_address(source_ip)
        if source_ip is not None
        else None
    )

    return event


def extract_timestamp(log_line: str):
    """Extract and validate a timestamp from the log line."""

    match = TIMESTAMP_PATTERN.search(log_line)

    if match is None:
        return None

    timestamp_text = match.group()

    # A regular expression checks the timestamp's shape, but not whether
    # its date and time values are actually valid.
    try:
        parsed_timestamp = datetime.strptime(
            timestamp_text,
            "%Y-%m-%d %H:%M:%S",
        )
    except ValueError:
        return None

    return parsed_timestamp.isoformat()


def analyze_log_file(
    log_path: str,
    failed_login_threshold: int = 5,
    max_file_size_bytes: int = MAX_LOG_FILE_SIZE_BYTES,
    max_line_size_bytes: int = MAX_LOG_LINE_SIZE_BYTES,
    max_events: int = MAX_LOG_EVENTS,
) -> dict:
    """Analyze a text log file for suspicious patterns and repeated failed logins."""

    # Validate the failed-login detection threshold.
    # A threshold must be a positive integer; True/False are not accepted.
    if (
        not isinstance(failed_login_threshold, int)
        or isinstance(failed_login_threshold, bool)
        or failed_login_threshold < 1
    ):
        raise ValueError(
            "Failed login threshold must be a positive integer."
        )

    # Validate the maximum accepted log-file size.
    # Explicitly reject bool because bool is a subclass of int in Python.
    if (
        not isinstance(max_file_size_bytes, int)
        or isinstance(max_file_size_bytes, bool)
        or max_file_size_bytes < 1
    ):
        raise ValueError(
            "Maximum log file size must be a positive integer."
        )

    # Validate the maximum accepted log-line size.
    if (
        not isinstance(max_line_size_bytes, int)
        or isinstance(max_line_size_bytes, bool)
        or max_line_size_bytes < 1
    ):
        raise ValueError(
            "Maximum log line size must be a positive integer."
        )

    # Validate the maximum number of detected events.
    # Reject bool because bool is a subclass of int in Python.
    if (
        not isinstance(max_events, int)
        or isinstance(max_events, bool)
        or max_events < 1
    ):
        raise ValueError(
            "Maximum event count must be a positive integer."
        )

    path = Path(log_path)

    # Fail early if the supplied path does not exist.
    if not path.exists():
        raise FileNotFoundError(
            f"Log file not found: {path}"
        )

    # A directory cannot be processed as a single log file.
    if not path.is_file():
        raise ValueError(
            f"Expected a file, not a directory: {path}"
        )

    # Reject oversized files before reading their contents.
    # This avoids unnecessary processing of files already known to be too big.
    # The reader also checks the limit during reading to detect file growth.
    file_size = path.stat().st_size

    if file_size > max_file_size_bytes:
        raise ValueError(
            f"Log file exceeds the maximum allowed size "
            f"of {max_file_size_bytes} bytes."
        )

    # Initialize counters for the different event categories.
    failed_login_count = 0
    warning_count = 0
    error_count = 0

    # Count failed-login events by source IP address.
    source_ip_counts = Counter()

    # Store detected events for later reporting and investigation.
    suspicious_events = []

    def append_suspicious_event(event, log_line):
        """
        Add a detected event only when the configured event limit allows it.

        Rejecting excess events prevents an incomplete report from being
        returned as though the entire log had been successfully analyzed.
        """
        if len(suspicious_events) >= max_events:
            raise ValueError(
                f"Log analysis exceeds the maximum allowed event count "
                f"of {max_events}."
            )

        suspicious_events.append(
            enrich_event_with_ip(event, log_line)
        )

    # Track the last processed line number.
    total_lines = 0

    # Binary mode is required so that file and line limits are measured
    # against actual bytes, independent of text decoding or newline translation.
    with path.open("rb") as log_file:

        # The helper enforces file and line limits while yielding complete lines.
        for line_number, raw_line in _iter_bounded_log_lines(
            log_file,
            max_file_size_bytes,
            max_line_size_bytes,
        ):
            total_lines = line_number

            # Preserve replacement behavior for invalid UTF-8.
            # Invalid byte sequences become replacement characters instead
            # of causing the entire log analysis to fail.
            line = raw_line.decode("utf-8", errors="replace")
            text = line.strip()

            # Skip empty lines because they cannot contain useful event data.
            if not text:
                continue

            # Extract a timestamp from the log line.
            timestamp = extract_timestamp(text)

            # Check whether the line indicates a failed login.
            # Any matching pattern is enough to classify the line as a failure.
            is_failed_login = any(
                pattern.search(text)
                for pattern in FAILED_LOGIN_PATTERNS
            )

            if is_failed_login:
                failed_login_count += 1

                event = {
                    "timestamp": timestamp,
                    "line_number": line_number,
                    "event_type": "failed_login",
                    "severity": get_event_severity("failed_login"),
                    "message": text,
                }

                # Enrich the event with its source IP and IP intelligence.
                append_suspicious_event(event, text)

                # Count IP addresses only in failed-login events.
                # Successful logins and other event types do not contribute
                # to the repeated failed-login detection threshold.
                for ip_address in extract_ip_addresses(text):
                    source_ip_counts[ip_address] += 1

            # Check whether the line indicates a successful login.
            is_successful_login = any(
                pattern.search(text)
                for pattern in SUCCESSFUL_LOGIN_PATTERNS
            )

            if is_successful_login:
                event = {
                    "timestamp": timestamp,
                    "line_number": line_number,
                    "event_type": "successful_login",
                    "severity": get_event_severity("successful_login"),
                    "message": text,
                }

                append_suspicious_event(event, text)

            # Detect and record warning events.
            if re.search(
                r"\bwarning\b|\bwarn\b",
                text,
                re.IGNORECASE,
            ):
                warning_count += 1

                event = {
                    "timestamp": timestamp,
                    "line_number": line_number,
                    "event_type": "warning",
                    "severity": get_event_severity("warning"),
                    "message": text,
                }

                append_suspicious_event(event, text)

            # Detect and record error and critical events.
            # The elif ensures a line matching both is recorded as an error,
            # preserving the existing event-classification behavior.
            if re.search(r"\berror\b", text, re.IGNORECASE):
                error_count += 1

                event = {
                    "timestamp": timestamp,
                    "line_number": line_number,
                    "event_type": "error",
                    "severity": get_event_severity("error"),
                    "message": text,
                }

                append_suspicious_event(event, text)

            elif re.search(r"\bcritical\b", text, re.IGNORECASE):
                error_count += 1

                event = {
                    "timestamp": timestamp,
                    "line_number": line_number,
                    "event_type": "critical",
                    "severity": get_event_severity("critical"),
                    "message": text,
                }

                append_suspicious_event(event, text)

    # Detect IP addresses reaching the configured threshold.
    repeated_failed_login_ips = []

    for ip_address, count in source_ip_counts.most_common():
        if count >= failed_login_threshold:
            # Ten or more failed-login entries from an IP are high severity.
            severity = "high" if count >= 10 else "medium"

            repeated_failed_login_ips.append({
                "ip_address": ip_address,
                "failed_login_count": count,
                "severity": severity,
            })

    # Return the same report structure used by the rest of ThreatLens AI.
    return {
        "file_path": str(path.resolve()),
        "total_lines": total_lines,
        "failed_login_count": failed_login_count,
        "warning_count": warning_count,
        "error_count": error_count,
        "source_ip_counts": dict(source_ip_counts.most_common()),
        "suspicious_events": suspicious_events,
        "failed_login_threshold": failed_login_threshold,
        "repeated_failed_login_ips": repeated_failed_login_ips,
    }
