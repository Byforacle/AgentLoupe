"""agentloupe command line.

  agentloupe record -- COMMAND...   capture one command and everything it starts
  agentloupe live --pid PID          capture a running process tree, with live UI
  agentloupe serve                   browse stored captures
  agentloupe ingest FILE             import collector JSONL
  agentloupe captures ...            list, export, delete, prune, purge
  agentloupe doctor                  check prerequisites
"""
from __future__ import annotations

import argparse
import os
import secrets
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Optional

from . import privacy
from .live import CaptureScope, CollectorConfig, LiveRunner
from .paths import data_dir, default_collector, default_db, default_ui_dir, ensure_private_dir, remove_sqlite_files
from .storage import Store
from .targets import resolve_executable, tls_binaries_for

DEFAULT_PORT = 7395
DEFAULT_RETENTION_DAYS = 30


class CliError(Exception):
    pass


def _say(message: str = "") -> None:
    print(message, file=sys.stderr, flush=True)


# --- shared argument groups ---------------------------------------------------

def _add_db(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--db", default=None,
                        help=f"SQLite database (default: {default_db()})")


def _db_path(args: argparse.Namespace) -> Path:
    return Path(args.db).expanduser() if args.db else default_db()


def _add_payload(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--payload", choices=privacy.MODES, default=privacy.METADATA,
        help="what to store: metadata (default; no prompt/response text), "
             "redacted (text with secrets masked), full (everything, plaintext)",
    )
    parser.add_argument(
        "--retention-days", type=float, default=DEFAULT_RETENTION_DAYS,
        help=f"delete captures older than this many days when starting "
             f"(default: {DEFAULT_RETENTION_DAYS}; 0 keeps everything)",
    )


def _add_ui(parser: argparse.ArgumentParser, *, port_default: int = DEFAULT_PORT) -> None:
    parser.add_argument("--host", default="127.0.0.1",
                        help="address for the web UI (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=port_default)
    parser.add_argument("--no-auth", action="store_true",
                        help="serve without an access token (loopback addresses only)")
    parser.add_argument("--ui-dir", default=None, help=argparse.SUPPRESS)


def _add_collector(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("collector")
    group.add_argument("--collector", default=None,
                       help="collector executable (default: ./agentloupe-collector, then PATH)")
    group.add_argument("--no-sudo", action="store_true",
                       help="start the collector directly even when not root "
                            "(it then needs BPF capabilities)")
    group.add_argument("--binary-path", action="append", default=[],
                       help="extra executable or library with its own TLS code (repeatable)")
    group.add_argument("--no-openssl", action="store_true",
                       help="do not probe the system OpenSSL library")
    group.add_argument("--net-prop", default="state", choices=("off", "accept", "state", "full"),
                       help="network propagation detail (default: state)")
    group.add_argument("--no-prop", action="store_true",
                       help="capture model traffic only, without propagation events")
    group.add_argument("--exclude-pid", type=int, action="append", default=[],
                       help="ignore this process (repeatable)")
    group.add_argument("--exclude-comm", action="append", default=[],
                       help="drop records whose command name matches (repeatable)")
    group.add_argument("--flush-ms", type=int, default=500, help=argparse.SUPPRESS)


# --- helpers -------------------------------------------------------------------

def _open_store(args: argparse.Namespace, *, payload: str = privacy.METADATA) -> Store:
    db_path = _db_path(args)
    ensure_private_dir(db_path.parent)
    return Store(db_path, payload_mode=payload)


def _apply_retention(store: Store, days: float) -> None:
    store.recover_interrupted()
    pruned = store.prune(days)
    if pruned:
        _say(f"Retention: deleted {len(pruned)} capture(s) older than {days:g} days.")


def _warn_payload(mode: str) -> None:
    if mode == privacy.FULL:
        _say("WARNING: --payload full stores prompts, responses, thinking, tool arguments and")
        _say("         file samples in plaintext. Treat the database as a secret; share exports")
        _say("         only after `agentloupe captures export --payload redacted`.")
    elif mode == privacy.REDACTED:
        _say("Payload: redacted. Conversation text is kept with recognizable secrets masked;")
        _say("         masking is pattern-based and can miss unusual secrets.")


def _access_token(args: argparse.Namespace) -> Optional[str]:
    from api.server import is_loopback_host

    if args.no_auth:
        if not is_loopback_host(args.host):
            raise CliError("--no-auth is only allowed when the UI listens on a loopback address")
        return None
    return os.environ.get("AGENTLOUPE_TOKEN") or secrets.token_urlsafe(24)


def _ui_url(args: argparse.Namespace, token: Optional[str]) -> str:
    host = args.host
    shown = "<this-host>" if host in ("0.0.0.0", "::") else (f"[{host}]" if ":" in host else host)
    suffix = f"/?token={token}" if token else "/"
    return f"http://{shown}:{args.port}{suffix}"


def _ui_dir(args: argparse.Namespace) -> Path:
    return Path(args.ui_dir) if args.ui_dir else default_ui_dir()


def _build_app(args: argparse.Namespace, db_path: Path, token: Optional[str], live_state=None):
    from api.server import build_app, is_loopback_host

    if not is_loopback_host(args.host):
        _say(f"WARNING: the UI listens on {args.host}; anyone who can reach it and has the")
        _say("         access token can read every stored capture.")
    return build_app(db_path, ui_dir=_ui_dir(args), live_state=live_state, token=token)


def _collector_path(args: argparse.Namespace) -> str:
    path = args.collector or default_collector()
    if not path or not Path(path).is_file():
        raise CliError(
            "collector not found: build it with `make` in the source tree, put "
            "agentloupe-collector on PATH, or pass --collector"
        )
    return str(path)


def _use_sudo(args: argparse.Namespace) -> bool:
    if os.geteuid() == 0 or args.no_sudo:
        return False
    _say("The collector needs root for eBPF; starting only the collector through sudo.")
    if subprocess.run(["sudo", "-v"]).returncode != 0:
        raise CliError("sudo authentication failed")
    return True


def _collector_config(args: argparse.Namespace, scope: CaptureScope, binaries: list[str]) -> CollectorConfig:
    seen: list[str] = []
    for path in [*binaries, *args.binary_path]:
        if path and path not in seen:
            seen.append(path)
    return CollectorConfig(
        collector=_collector_path(args),
        scope=scope,
        binary_paths=seen,
        openssl=not args.no_openssl,
        net_prop=args.net_prop,
        prop=not args.no_prop,
        exclude_pids=set(args.exclude_pid),
        exclude_comms={c for c in args.exclude_comm if c},
        sudo=_use_sudo(args),
    )


def _start_ui_thread(app, host: str, port: int):
    import uvicorn

    server = uvicorn.Server(uvicorn.Config(app, host=host, port=port, log_level="warning",
                                           access_log=False))
    thread = threading.Thread(target=server.run, name="agentloupe-ui", daemon=True)
    thread.start()
    return server, thread


def _capture_counts(store: Store) -> dict[str, int]:
    def count(table: str) -> int:
        return store.conn.execute(
            f"SELECT COUNT(*) FROM {table} WHERE capture_id = ?", (store.capture_id,)
        ).fetchone()[0]
    return {
        "llm_calls": count("llm_calls"),
        "tool_calls": count("tool_calls"),
        "audit_events": count("audit_events"),
        "processes": count("process_nodes"),
    }


# --- record --------------------------------------------------------------------

def _record(args: argparse.Namespace) -> int:
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        raise CliError("nothing to record: agentloupe record [options] -- COMMAND [ARGS...]")
    if resolve_executable(command[0]) is None:
        raise CliError(f"command not found: {command[0]}")
    if os.geteuid() == 0 and not os.environ.get("AGENTLOUPE_ALLOW_ROOT_TARGET"):
        _say("Note: the recorded command runs as root. Run agentloupe as your normal user;")
        _say("      only the collector needs root and is started through sudo.")

    binaries = [] if args.no_auto_binary else tls_binaries_for(command[0])

    # The command is forked first (before any thread or database exists) and
    # held before exec until the probes are attached, so its first TLS write
    # is already inside the capture scope.
    gate_read, gate_write = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(gate_write)
        for signum in (signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(signum, signal.SIG_DFL)
        go = os.read(gate_read, 1)
        os.close(gate_read)
        if go != b"1":
            os._exit(125)
        try:
            os.execvp(command[0], command)
        except OSError as exc:
            print(f"agentloupe: cannot run {command[0]}: {exc}", file=sys.stderr)
        os._exit(127)
    os.close(gate_read)

    def release(ok: bool) -> None:
        os.write(gate_write, b"1" if ok else b"0")
        os.close(gate_write)

    scope = CaptureScope("tree", pid=child)
    try:
        store = _open_store(args, payload=args.payload)
    except BaseException:
        release(False)
        os.waitpid(child, 0)
        raise
    log = None
    if args.quiet_collector:
        log = (ensure_private_dir(data_dir()) / "collector.log").open("a", encoding="utf-8")
    try:
        _apply_retention(store, args.retention_days)
        config = _collector_config(args, scope, binaries)
    except BaseException:
        release(False)
        os.waitpid(child, 0)
        store.close()
        raise
    store.begin_capture("record", scope=scope.as_dict(), command=command,
                        attributes={"tls_binaries": config.binary_paths})
    runner = LiveRunner(store=store, config=config, flush_ms=args.flush_ms,
                        log=log, own_process_group=True)

    ui = None
    if args.ui:
        token = _access_token(args)
        ui = _start_ui_thread(_build_app(args, store.path, token, runner.state), args.host, args.port)

    runner.start()
    if not runner.wait_ready(timeout=60):
        release(False)
        os.waitpid(child, 0)
        runner.stop()
        store.end_capture("interrupted")
        store.close()
        status = runner.state.snapshot()
        raise CliError(
            "collector did not start: "
            + (status.get("last_stderr") or status.get("last_error") or "see messages above")
        )

    _say(f"Recording {' '.join(command)}")
    _say(f"  capture  {store.capture_id}")
    _say(f"  scope    {scope.describe()}")
    _say(f"  payload  {args.payload}   database {store.path}")
    if config.binary_paths:
        _say(f"  TLS code {', '.join(config.binary_paths)} (+ system OpenSSL)")
    if ui is not None:
        _say(f"  live UI  {_ui_url(args, token)}")
    _warn_payload(args.payload)
    _say("")

    # Ctrl-C belongs to the recorded command; agentloupe waits for it to exit.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGQUIT, signal.SIG_IGN)
    forward: Callable[[int, object], None] = lambda signum, _frame: os.kill(child, signum)
    signal.signal(signal.SIGTERM, forward)
    signal.signal(signal.SIGHUP, forward)
    release(True)

    _, wait_status = os.waitpid(child, 0)
    exit_code = os.waitstatus_to_exitcode(wait_status)
    # Effects can outlive the command: another process may open a file the
    # agent wrote seconds or minutes later. Keep tracing for --linger seconds.
    lingering = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: lingering.set())
    if args.linger >= 2:
        _say(f"Command exited; following its effects for {args.linger:g} s more (Ctrl-C to stop).")
    lingering.wait(max(args.linger, 0.5))
    runner.stop()
    store.end_capture("complete")
    counts = _capture_counts(store)
    store.close()
    if ui is not None:
        ui[0].should_exit = True
        ui[1].join(timeout=3)
    if log is not None:
        log.close()

    stats = runner.state.snapshot()["collector_stats"]
    _say("")
    _say(f"Captured {counts['llm_calls']} model calls, {counts['tool_calls']} tool calls, "
         f"{counts['processes']} processes, {counts['audit_events']} events")
    if stats.get("capture_incomplete"):
        _say(f"WARNING: the kernel dropped events: {stats}")
    _say(f"  capture  {store.capture_id}  ({store.path})")
    _say("  view     agentloupe serve")
    return exit_code if exit_code >= 0 else 128 - exit_code


# --- live ------------------------------------------------------------------------

def _resolve_claude_binary() -> str:
    path = resolve_executable("claude")
    if path is None:
        raise CliError("Claude Code executable 'claude' was not found in PATH")
    return str(path)


def _confirm_system_wide(args: argparse.Namespace) -> None:
    _say("WARNING: --system-wide captures TLS plaintext of EVERY process on this host:")
    _say("         browsers using the system OpenSSL, services, and other users' programs.")
    _say(f"         Payload mode is '{args.payload}'. Prefer --pid, --uid, or `agentloupe record`.")
    if args.yes:
        return
    if not sys.stdin.isatty():
        raise CliError("--system-wide needs --yes when not run from a terminal")
    if input("Type 'yes' to capture every process: ").strip().lower() != "yes":
        raise CliError("system-wide capture not confirmed")


def _live_scope(args: argparse.Namespace) -> tuple[CaptureScope, list[str]]:
    given = [name for name in ("pid", "uid") if getattr(args, name) is not None]
    if args.system_wide:
        given.append("system-wide")
    if len(given) > 1:
        raise CliError("choose one scope: --pid, --uid, or --system-wide")
    binaries = [_resolve_claude_binary()] if args.claude else []
    if args.pid is not None:
        if not Path(f"/proc/{args.pid}").exists():
            raise CliError(f"process {args.pid} does not exist")
        exe = Path(f"/proc/{args.pid}/exe")
        try:
            from .targets import has_tls_code
            resolved = exe.resolve(strict=True)
            if has_tls_code(resolved):
                binaries.append(str(resolved))
        except OSError:
            pass
        return CaptureScope("tree", pid=args.pid), binaries
    if args.uid is not None:
        return CaptureScope("uid", uid=args.uid), binaries
    if args.system_wide:
        _confirm_system_wide(args)
        return CaptureScope("system"), binaries
    if args.claude:
        uid = int(os.environ.get("SUDO_UID", os.getuid()))
        return CaptureScope("uid", uid=uid), binaries
    raise CliError(
        "live capture needs a scope:\n"
        "  --pid PID        a running agent and every process it starts\n"
        "  --uid UID        every process of one user\n"
        "  --system-wide    every process on the host (asks for confirmation)\n"
        "or record a new command instead: agentloupe record -- COMMAND"
    )


def _live(args: argparse.Namespace) -> int:
    import uvicorn

    scope, binaries = _live_scope(args)
    token = _access_token(args)
    store = _open_store(args, payload=args.payload)
    _apply_retention(store, args.retention_days)
    if args.claude:
        args.no_openssl = True
    config = _collector_config(args, scope, binaries)
    store.begin_capture("live", scope=scope.as_dict(), attributes={"tls_binaries": config.binary_paths})
    runner = LiveRunner(store=store, config=config, flush_ms=args.flush_ms)
    app = _build_app(args, store.path, token, runner.state)

    runner.start()
    if not runner.wait_ready(timeout=60):
        runner.stop()
        store.end_capture("interrupted")
        store.close()
        raise CliError("collector did not start; see the messages above")

    _say(f"Capturing {scope.describe()}")
    _say(f"  capture  {store.capture_id}   payload {args.payload}   database {store.path}")
    _warn_payload(args.payload)
    _say(f"  UI       {_ui_url(args, token)}")
    server = uvicorn.Server(uvicorn.Config(app, host=args.host, port=args.port,
                                           log_level="warning", access_log=False))
    try:
        server.run()
    finally:
        runner.stop()
        store.end_capture("complete")
        store.close()
    return 0


# --- serve / ingest / captures ------------------------------------------------------

def _serve(args: argparse.Namespace) -> int:
    import uvicorn

    db_path = _db_path(args)
    if not db_path.exists():
        raise CliError(f"no database at {db_path}; record a capture first")
    token = _access_token(args)
    store = Store(db_path)      # runs schema migrations if needed
    store.recover_interrupted()
    store.close()
    app = _build_app(args, db_path, token)
    _say(f"AgentLoupe UI: {_ui_url(args, token)}")
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning", access_log=False)
    return 0


def _ingest(args: argparse.Namespace) -> int:
    from .ingest import file_digest, ingest
    from .reader import iter_records, iter_stdin

    store = _open_store(args, payload=args.payload)
    _apply_retention(store, args.retention_days)
    if args.input == "-":
        records, source, digest = iter_stdin(), "stdin", None
    else:
        path = Path(args.input)
        digest = file_digest(path)
        known = store.conn.execute(
            "SELECT id FROM captures WHERE json_extract(attributes_json, '$.sha256') = ?",
            (digest,),
        ).fetchall()
        if known and not args.force:
            store.close()
            _say(f"{path} is already stored as {', '.join(r[0] for r in known)}; "
                 "use --force to import it again")
            return 0
        records, source = iter_records(str(path)), path.name
    results = ingest(store, records, source=source,
                     attributes={"sha256": digest} if digest else None)
    store.close()
    for result in results:
        _say("ingest: " + ", ".join(f"{k}={v}" for k, v in result.items()))
    _say(f"database: {_db_path(args)}")
    return 0


def _captures(args: argparse.Namespace) -> int:
    db_path = _db_path(args)
    if args.action == "purge":
        if not args.yes:
            raise CliError(f"purge deletes {db_path} and every capture in it; pass --yes")
        removed = remove_sqlite_files(db_path)
        _say(f"removed {len(removed)} file(s)" if removed else f"nothing to remove at {db_path}")
        return 0
    if not db_path.exists():
        raise CliError(f"no database at {db_path}")
    store = Store(db_path)
    try:
        if args.action == "list":
            rows = store.list_captures()
            if not rows:
                _say("no captures")
            for row in rows:
                started = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row["started_at_ms"] / 1000))
                print(f"{row['id']}  {started}  {row['kind']:<6} {row['status']:<11} "
                      f"{row['payload_mode']:<8} calls={row['llm_calls']:<4} "
                      f"events={row['audit_events']}")
        elif args.action == "delete":
            for capture_id in args.capture_ids:
                if not store.delete_capture(capture_id):
                    raise CliError(f"no capture {capture_id}")
                _say(f"deleted {capture_id}")
        elif args.action == "prune":
            removed = store.prune(args.older_than_days)
            _say(f"deleted {len(removed)} capture(s)")
        elif args.action == "export":
            from .export import build_export, write_export
            try:
                document = build_export(db_path, args.capture_id, args.payload)
            except KeyError:
                raise CliError(f"no capture {args.capture_id}") from None
            write_export(document, args.out)
            if args.out != "-":
                _say(f"exported {args.capture_id} ({document['payload_mode']}) to {args.out}")
    finally:
        store.close()
    return 0


def _doctor(args: argparse.Namespace) -> int:
    from .doctor import print_report, run_checks

    collector = args.collector or default_collector()
    return print_report(run_checks(collector=collector, host=args.host, port=args.port, pid=args.pid))


# --- parser ------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        "agentloupe",
        description="Non-intrusive causal observability for AI agents (eBPF).",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("record", help="capture a command and every process it starts",
                       usage="agentloupe record [options] -- COMMAND [ARGS...]")
    _add_db(p)
    _add_payload(p)
    _add_collector(p)
    _add_ui(p)
    p.add_argument("--ui", action="store_true", help="serve the live web UI while recording")
    p.add_argument("--linger", type=float, default=3.0, metavar="SECONDS",
                   help="keep tracing for this long after the command exits, to catch delayed "
                        "effects such as another process reading a file it wrote (default: 3)")
    p.add_argument("--no-auto-binary", action="store_true",
                   help="do not attach to TLS code inside the command's own executable")
    p.add_argument("--quiet-collector", action="store_true",
                   help=f"write collector messages to {data_dir() / 'collector.log'}")
    p.add_argument("command", nargs=argparse.REMAINDER)
    p.set_defaults(func=_record)

    p = sub.add_parser("live", help="capture a running process tree with a live web UI")
    scope = p.add_argument_group("scope (one is required)")
    scope.add_argument("--pid", type=int, default=None,
                       help="a running process and every process it starts")
    scope.add_argument("--uid", type=int, default=None, help="every process of one user")
    scope.add_argument("--system-wide", action="store_true",
                       help="every process on the host (asks for confirmation)")
    scope.add_argument("--claude", action="store_true",
                       help="attach to Claude Code's built-in TLS; scope defaults to your user")
    p.add_argument("--yes", action="store_true", help="skip the --system-wide confirmation")
    _add_db(p)
    _add_payload(p)
    _add_collector(p)
    _add_ui(p)
    p.set_defaults(func=_live)

    p = sub.add_parser("serve", help="browse stored captures in the web UI")
    _add_db(p)
    _add_ui(p)
    p.set_defaults(func=_serve)

    p = sub.add_parser("ingest", help="import collector JSONL (a file or - for stdin)")
    p.add_argument("input")
    p.add_argument("--force", action="store_true", help="import a file again")
    _add_db(p)
    _add_payload(p)
    p.set_defaults(func=_ingest)

    p = sub.add_parser("captures", help="list, export, delete, prune or purge captures")
    _add_db(p)
    actions = p.add_subparsers(dest="action", required=True)

    def action(name: str, help_text: str) -> argparse.ArgumentParser:
        parser = actions.add_parser(name, help=help_text)
        # Accept --db after the action too, without overriding one given before it.
        parser.add_argument("--db", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
        return parser

    action("list", "list captures")
    a = action("delete", "delete captures")
    a.add_argument("capture_ids", nargs="+")
    a = action("prune", "delete captures older than N days")
    a.add_argument("--older-than-days", type=float, required=True)
    a = action("export", "write one capture as JSON (mode 0600)")
    a.add_argument("capture_id")
    a.add_argument("-o", "--out", required=True, help="output file, or - for stdout")
    a.add_argument("--payload", choices=privacy.MODES, default=privacy.REDACTED,
                   help="export at most this much payload (default: redacted)")
    a = action("purge", "delete the whole database")
    a.add_argument("--yes", action="store_true")
    p.set_defaults(func=_captures)

    p = sub.add_parser("doctor", help="check prerequisites")
    p.add_argument("--collector", default=None)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--pid", type=int, default=None, help="also inspect this process")
    p.set_defaults(func=_doctor)
    return parser


def cli(argv: Optional[list[str]] = None) -> int:
    os.umask(0o077)     # anything we create is private to the user
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except CliError as exc:
        print(f"agentloupe: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(cli())
