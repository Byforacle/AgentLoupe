"""Environment checks for running AgentLoupe locally."""
from __future__ import annotations

import os
import platform
import shutil
import socket
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional


@dataclass
class CheckResult:
    name: str
    ok: bool
    detail: str
    required: bool = True


def _which(name: str) -> Optional[str]:
    return shutil.which(name)


def _cmd_version(cmd: list[str]) -> str:
    try:
        proc = subprocess.run(
            cmd,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=3,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return str(exc)
    line = (proc.stdout or "").strip().splitlines()
    return line[0] if line else f"exit={proc.returncode}"


def _port_free(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(1)
        return sock.connect_ex((host, port)) != 0


def _read_comm(pid: int) -> Optional[str]:
    try:
        return Path(f"/proc/{pid}/comm").read_text(encoding="utf-8").strip()
    except OSError:
        return None


def _pid_has_tls_library(pid: int) -> Optional[bool]:
    try:
        maps = Path(f"/proc/{pid}/maps").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    needles = ("libssl.so", "boringssl", "libnode.so")
    return any(needle in maps.lower() for needle in needles)


def _kernel_at_least(major: int, minor: int) -> tuple[bool, str]:
    release = platform.release()
    parts = release.split(".")
    try:
        found = (int(parts[0]), int("".join(ch for ch in parts[1] if ch.isdigit()) or 0))
    except (IndexError, ValueError):
        return False, release
    return found >= (major, minor), release


def _mode_of(path: Path) -> Optional[int]:
    try:
        return path.stat().st_mode & 0o777
    except OSError:
        return None


def run_checks(
    *,
    collector: Optional[str | Path],
    host: str,
    port: int,
    pid: Optional[int] = None,
) -> list[CheckResult]:
    from .paths import data_dir, default_db

    linux = platform.system() == "Linux"
    kernel_ok, kernel = _kernel_at_least(5, 17)
    checks = [
        CheckResult("os", linux and platform.machine() in ("x86_64", "amd64"),
                    f"{platform.system()} {platform.machine()}"),
        CheckResult("kernel", linux and kernel_ok, f"{kernel} (5.17 or newer)"),
        CheckResult("btf", Path("/sys/kernel/btf/vmlinux").exists(), "/sys/kernel/btf/vmlinux"),
        CheckResult(
            "python",
            sys.version_info >= (3, 11),
            f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        ),
    ]

    collector_path = Path(collector) if collector else None
    collector_ok = bool(collector_path and collector_path.is_file() and os.access(collector_path, os.X_OK))
    checks.append(CheckResult(
        "collector", collector_ok,
        str(collector_path) if collector_path else "not found (run `make`, or put agentloupe-collector on PATH)",
    ))
    # Build tools only matter when the collector still has to be built.
    for tool in ("clang", "bpftool", "gcc", "make"):
        path = _which(tool)
        checks.append(CheckResult(
            tool, path is not None,
            f"{path} ({_cmd_version([tool, '--version'])})" if path else "not found",
            required=not collector_ok,
        ))

    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    checks.append(CheckResult(
        "privilege", is_root or _which("sudo") is not None,
        "root" if is_root else "collector will be started through sudo",
    ))
    checks.append(CheckResult("port", _port_free(host, port), f"{host}:{port}", required=False))

    directory = data_dir()
    mode = _mode_of(directory)
    checks.append(CheckResult(
        "data-dir", mode is None or mode & 0o077 == 0,
        f"{directory} ({'not created yet' if mode is None else oct(mode)})",
        required=False,
    ))
    db_mode = _mode_of(default_db())
    if db_mode is not None:
        checks.append(CheckResult(
            "db-mode", db_mode & 0o077 == 0, f"{default_db()} ({oct(db_mode)})", required=False,
        ))

    if pid is not None:
        comm = _read_comm(pid)
        checks.append(CheckResult(
            "target-pid", comm is not None, f"{pid} ({comm})" if comm else f"{pid} not found",
        ))
        tls = _pid_has_tls_library(pid)
        checks.append(CheckResult(
            "target-tls", tls is True,
            "TLS library mapped" if tls else "no known TLS library mapped; pass --binary-path",
            required=False,
        ))
    return checks


def print_report(checks: Iterable[CheckResult]) -> int:
    failed_required = False
    for check in checks:
        status = "ok" if check.ok else ("warn" if not check.required else "fail")
        print(f"{status:4} {check.name:12} {check.detail}")
        if check.required and not check.ok:
            failed_required = True
    return 1 if failed_required else 0
