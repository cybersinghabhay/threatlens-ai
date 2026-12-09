
import pytest

from threatlens_ai.atomic_writer import write_text_atomic


def test_writes_new_file_atomically(tmp_path):
    destination = tmp_path / "baseline.json"

    write_text_atomic(destination, '{"sample": "hash"}')

    assert destination.read_text(encoding="utf-8") == (
        '{"sample": "hash"}'
    )


def test_replaces_existing_file(tmp_path):
    destination = tmp_path / "baseline.json"
    destination.write_text("old content", encoding="utf-8")

    write_text_atomic(destination, "new content")

    assert destination.read_text(encoding="utf-8") == "new content"


def test_preserves_original_if_replace_fails(tmp_path, monkeypatch):
    destination = tmp_path / "baseline.json"
    destination.write_text("original content", encoding="utf-8")

    def simulate_replace_failure(source, target):
        raise OSError("Simulated replacement failure")

    monkeypatch.setattr(
        "threatlens_ai.atomic_writer.os.replace",
        simulate_replace_failure,
    )

    with pytest.raises(OSError, match="Simulated replacement failure"):
        write_text_atomic(destination, "replacement content")

    # The original baseline must remain unchanged.
    assert destination.read_text(encoding="utf-8") == "original content"

    # Failed operations must not leave temporary files behind.
    temporary_files = list(tmp_path.glob(".baseline.json.*.tmp"))
    assert temporary_files == []
