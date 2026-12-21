"""Find the executables whose TLS code the collector must attach to.

Most runtimes call the system OpenSSL, which the collector always probes.
Some carry TLS inside their own executable: Node.js links OpenSSL statically,
and Claude Code (Bun) links a stripped BoringSSL. For a recorded command we
follow the command to the ELF file that will actually run, including the
interpreter named on a script's #! line, and keep it when it contains TLS code.
"""
from __future__ import annotations

import mmap
import os
import shutil
from pathlib import Path
from typing import Optional

_ELF_MAGIC = b"\x7fELF"
# OpenSSL/BoringSSL symbol names, and the prologue of Bun's stripped
# BoringSSL read function (see bpf/proc_util.h).
_TLS_SIGNATURES = (
    b"SSL_write\x00",
    b"\x55\x48\x89\xe5\x41\x57\x41\x56\x53\x50\x48\x83\xbf\x98\x00\x00\x00\x00\x74",
)


def resolve_executable(command: str) -> Optional[Path]:
    found = shutil.which(command) if os.sep not in command else command
    if not found:
        return None
    try:
        path = Path(found).resolve(strict=True)
    except OSError:
        return None
    return path if path.is_file() else None


def _shebang(path: Path) -> Optional[list[str]]:
    try:
        with path.open("rb") as handle:
            head = handle.readline(512)
    except OSError:
        return None
    if not head.startswith(b"#!"):
        return None
    parts = head[2:].decode("utf-8", "replace").split()
    if not parts:
        return None
    if Path(parts[0]).name == "env":
        # "#!/usr/bin/env node" or "#!/usr/bin/env -S node --flag"
        rest = [p for p in parts[1:] if not p.startswith("-")]
        return rest[:1] or None
    return parts[:1]


def is_elf(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(4) == _ELF_MAGIC
    except OSError:
        return False


def has_tls_code(path: Path) -> bool:
    try:
        with path.open("rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as image:
            return any(image.find(signature) >= 0 for signature in _TLS_SIGNATURES)
    except (OSError, ValueError):
        return False


def command_executable(command: str) -> Optional[Path]:
    """The ELF that runs for `command`, following up to three #! hops."""
    path = resolve_executable(command)
    for _ in range(3):
        if path is None or is_elf(path):
            return path
        interpreter = _shebang(path)
        if not interpreter:
            return None
        path = resolve_executable(interpreter[0])
    return path if path is not None and is_elf(path) else None


def tls_binaries_for(command: str) -> list[str]:
    executable = command_executable(command)
    if executable is not None and has_tls_code(executable):
        return [str(executable)]
    return []
