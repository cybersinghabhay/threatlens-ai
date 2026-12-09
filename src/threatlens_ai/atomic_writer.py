
"""Utilities for safely writing files using atomic replacement."""

import os
import tempfile
from pathlib import Path


def write_text_atomic(
    file_path: str | Path,
    content: str,
    encoding: str = "utf-8",
) -> None:
    """Write text safely by replacing the destination after a complete write.

    The temporary file is created in the destination directory so that
    os.replace() operates on the same filesystem. This helps prevent an
    interrupted write from leaving the original file partially overwritten.
    """
    destination = Path(file_path)
    temporary_path = None

    try:
        # Create the temporary file beside the destination to support
        # atomic replacement on the same filesystem.
        file_descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{destination.name}.",
            suffix=".tmp",
            dir=destination.parent,
        )
        temporary_path = Path(temporary_name)

        # Close the temporary file automatically, even if writing fails.
        with os.fdopen(
            file_descriptor,
            mode="w",
            encoding=encoding,
        ) as temporary_file:
            temporary_file.write(content)

            # Flush Python's buffer and request that the OS flush file data.
            temporary_file.flush()
            os.fsync(temporary_file.fileno())

        # Replace the destination only after the temporary file is complete.
        os.replace(temporary_path, destination)

    finally:
        # Remove leftover temporary files after a failed write or replacement.
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
