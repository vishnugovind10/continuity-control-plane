"""Small helpers for reading deployment secrets safely."""

from __future__ import annotations

import os
from pathlib import Path


def read_secret_setting(name: str, default: str = "") -> str:
    """Read a sensitive config value inline or from a mounted secret file."""
    inline_value = os.environ.get(name, "")
    file_path = os.environ.get(f"{name}_FILE", "").strip()
    if inline_value.strip() and file_path:
        raise RuntimeError(f"configure only {name} or {name}_FILE")
    if not file_path:
        return inline_value or default
    try:
        content = Path(file_path).read_bytes()
    except OSError as error:
        raise RuntimeError(f"could not read {name}_FILE") from error
    if len(content) > 1_048_576:
        raise RuntimeError(f"{name}_FILE exceeds the 1 MiB configuration limit")
    try:
        return content.decode("utf-8").rstrip("\r\n")
    except UnicodeDecodeError as error:
        raise RuntimeError(f"{name}_FILE must contain UTF-8 text") from error
