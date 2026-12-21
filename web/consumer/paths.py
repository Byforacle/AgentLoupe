"""Where AgentLoupe keeps captured data, and how files are created.

Captured data is sensitive, so the data directory is created with mode 0700
and every database or export file with mode 0600, whatever the umask.
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Optional

PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600

_REPO_ROOT = Path(__file__).resolve().parents[2]


def data_dir() -> Path:
    """$AGENTLOUPE_HOME, else $XDG_DATA_HOME/agentloupe, else ~/.local/share/agentloupe."""
    explicit = os.environ.get("AGENTLOUPE_HOME")
    if explicit:
        return Path(explicit).expanduser()
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".local" / "share"
    return base / "agentloupe"


def default_db() -> Path:
    return data_dir() / "agentloupe.db"


def ensure_private_dir(path: Path) -> Path:
    """Create `path` (and missing parents) with mode 0700.

    An existing directory is tightened only when it is AgentLoupe's own data
    directory; a user-chosen directory such as the working directory is left
    alone, because the files inside are 0600 anyway.
    """
    path = path.expanduser()
    if not path.exists():
        path.mkdir(mode=PRIVATE_DIR_MODE, parents=True, exist_ok=True)
        os.chmod(path, PRIVATE_DIR_MODE)
    elif path.resolve() == data_dir().resolve() and _owned(path):
        os.chmod(path, PRIVATE_DIR_MODE)
    return path


def _owned(path: Path) -> bool:
    try:
        return path.stat().st_uid == os.geteuid()
    except OSError:
        return False


def secure_file(path: Path) -> Path:
    """Create `path` with mode 0600 if missing; tighten it if we own it."""
    ensure_private_dir(path.parent)
    fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_CLOEXEC", 0), PRIVATE_FILE_MODE)
    os.close(fd)
    if _owned(path):
        os.chmod(path, PRIVATE_FILE_MODE)
    return path


def sqlite_files(db_path: Path) -> list[Path]:
    return [Path(str(db_path) + suffix) for suffix in ("", "-wal", "-shm", "-journal")]


def tighten_sqlite_files(db_path: Path) -> None:
    for candidate in sqlite_files(db_path):
        if candidate.exists() and _owned(candidate):
            os.chmod(candidate, PRIVATE_FILE_MODE)


def remove_sqlite_files(db_path: Path) -> list[Path]:
    removed = []
    for candidate in sqlite_files(db_path):
        try:
            candidate.unlink()
            removed.append(candidate)
        except FileNotFoundError:
            pass
    return removed


def default_collector() -> Optional[str]:
    """The collector built in the source tree, else one on PATH."""
    built = _REPO_ROOT / "agentloupe-collector"
    if built.is_file():
        return str(built)
    return shutil.which("agentloupe-collector")


def default_ui_dir() -> Path:
    return Path(__file__).resolve().parents[1] / "agentloupe" / "ui"
