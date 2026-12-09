
import json

import pytest

from threatlens_ai.file_integrity import (
    calculate_sha256,
    check_integrity,
    save_baseline,
)


def test_unchanged_file_passes(tmp_path):
    sample = tmp_path / "sample.txt"
    baseline = tmp_path / "baseline.json"
    sample.write_text("Original content", encoding="utf-8")

    save_baseline(str(sample), str(baseline))

    result = check_integrity(str(sample), str(baseline))

    assert result == "INTEGRITY OK: No changes detected."


def test_modified_file_is_detected(tmp_path):
    sample = tmp_path / "sample.txt"
    baseline = tmp_path / "baseline.json"
    sample.write_text("Original content", encoding="utf-8")

    save_baseline(str(sample), str(baseline))
    sample.write_text("Modified content", encoding="utf-8")

    result = check_integrity(str(sample), str(baseline))

    assert result == "WARNING: File modification detected!"


def test_missing_file_raises_error(tmp_path):
    missing = tmp_path / "missing.txt"
    baseline = tmp_path / "baseline.json"

    with pytest.raises(FileNotFoundError):
        check_integrity(str(missing), str(baseline))


def test_missing_baseline_raises_error(tmp_path):
    sample = tmp_path / "sample.txt"
    baseline = tmp_path / "missing_baseline.json"
    sample.write_text("Original content", encoding="utf-8")

    with pytest.raises(FileNotFoundError):
        check_integrity(str(sample), str(baseline))


def test_corrupted_baseline_raises_value_error(tmp_path):
    sample = tmp_path / "sample.txt"
    baseline = tmp_path / "baseline.json"

    sample.write_text("Original content", encoding="utf-8")
    baseline.write_text("{invalid json", encoding="utf-8")

    with pytest.raises(ValueError, match="invalid JSON"):
        check_integrity(str(sample), str(baseline))


def test_non_object_baseline_raises_value_error(tmp_path):
    sample = tmp_path / "sample.txt"
    baseline = tmp_path / "baseline.json"

    sample.write_text("Original content", encoding="utf-8")
    baseline.write_text("[]", encoding="utf-8")

    with pytest.raises(ValueError, match="expected a JSON object"):
        check_integrity(str(sample), str(baseline))


def test_empty_file_has_valid_sha256(tmp_path):
    empty_file = tmp_path / "empty.txt"
    empty_file.write_bytes(b"")

    result = calculate_sha256(str(empty_file))

    assert result == (
        "e3b0c44298fc1c149afbf4c8996fb924"
        "27ae41e4649b934ca495991b7852b855"
    )


@pytest.mark.parametrize(
    "invalid_hash",
    [
        "invalid",
        "a" * 63,
        "g" * 64,
        "",
        123,
        None,
    ],
)
def test_invalid_baseline_hash_is_rejected(tmp_path, invalid_hash):
    sample = tmp_path / "sample.txt"
    baseline = tmp_path / "baseline.json"

    sample.write_text("Original content", encoding="utf-8")
    baseline.write_text(
        json.dumps({str(sample.resolve()): invalid_hash}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Invalid SHA-256 hash"):
        check_integrity(str(sample), str(baseline))


def test_missing_baseline_entry_raises_key_error(tmp_path):
    sample = tmp_path / "sample.txt"
    baseline = tmp_path / "baseline.json"

    sample.write_text("Original content", encoding="utf-8")
    baseline.write_text("{}", encoding="utf-8")

    with pytest.raises(KeyError, match="no saved baseline"):
        check_integrity(str(sample), str(baseline))


def test_saving_multiple_files_preserves_existing_baseline(tmp_path):
    first = tmp_path / "first.txt"
    second = tmp_path / "second.txt"
    baseline = tmp_path / "baseline.json"

    first.write_text("First file", encoding="utf-8")
    second.write_text("Second file", encoding="utf-8")

    save_baseline(str(first), str(baseline))
    save_baseline(str(second), str(baseline))

    assert check_integrity(str(first), str(baseline)) == (
        "INTEGRITY OK: No changes detected."
    )
    assert check_integrity(str(second), str(baseline)) == (
        "INTEGRITY OK: No changes detected."
    )


def test_preserves_existing_baseline_if_atomic_write_fails(
    tmp_path,
    monkeypatch,
):
    sample = tmp_path / "sample.txt"
    baseline = tmp_path / "baseline.json"

    sample.write_text("Original content", encoding="utf-8")
    # Use a valid SHA-256 value so baseline validation succeeds.
    baseline.write_text(
        '{"previous": "' + ("a" * 64) + '"}',
        encoding="utf-8",
    )

    def simulate_replace_failure(source, destination):
        raise OSError("Simulated replacement failure")

    monkeypatch.setattr(
        "threatlens_ai.atomic_writer.os.replace",
        simulate_replace_failure,
    )

    with pytest.raises(OSError, match="Simulated replacement failure"):
        save_baseline(str(sample), str(baseline))

    assert baseline.read_text(encoding="utf-8") == (
        '{"previous": "' + ("a" * 64) + '"}'
    )

    # Confirm that the temporary file was cleaned up.
    assert list(tmp_path.glob(".baseline.json.*.tmp")) == []
