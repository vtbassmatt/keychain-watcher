"""Realtime monitor for macOS Keychain activity via the unified log.

Streams ``log stream`` output from the ``com.apple.securityd`` subsystem
and parses it to identify which processes are making Keychain calls and
what operations they perform.
"""

from __future__ import annotations

import re
import subprocess
import threading
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable

# --- Parsed event types ---


@dataclass
class ClientConnection:
    """A process connected to securityd."""

    timestamp: str
    pid: int
    process_path: str
    uid: int | None = None
    session: int | None = None

    def describe(self) -> str:
        name = self.process_path.rsplit("/", 1)[-1]
        return f"[{self.timestamp}] CLIENT  pid={self.pid}  {name} ({self.process_path})"


@dataclass
class KeychainOperation:
    """An operation request made to securityd."""

    timestamp: str
    pid: int
    operation: str
    session: int | None = None

    def describe(self, process_map: dict[int, str] | None = None) -> str:
        name = "?"
        if process_map and self.pid in process_map:
            name = process_map[self.pid].rsplit("/", 1)[-1]
        return f"[{self.timestamp}] OP      pid={self.pid} ({name})  {self.operation}"


@dataclass
class ClientDisconnect:
    """A process disconnected from securityd."""

    timestamp: str
    pid: int

    def describe(self, process_map: dict[int, str] | None = None) -> str:
        name = "?"
        if process_map and self.pid in process_map:
            name = process_map[self.pid].rsplit("/", 1)[-1]
        return f"[{self.timestamp}] DISCONN pid={self.pid} ({name})"


Event = ClientConnection | KeychainOperation | ClientDisconnect


# --- PID resolution ---


def resolve_pid(pid: int) -> str | None:
    """Look up the executable path for a running process by PID.

    Returns the full path (e.g. ``/usr/sbin/securityd``) or *None* if
    the process has already exited or the lookup fails.
    """
    try:
        result = subprocess.run(
            ["ps", "-p", str(pid), "-o", "comm="],
            capture_output=True, text=True, timeout=5,
        )
        path = result.stdout.strip()
        return path if path else None
    except Exception:
        return None


# --- Log line parsers ---

# "client new: pid:76857 session:100025 /usr/bin/security taskPort:33927 ..."
_CLIENT_RE = re.compile(
    r"client new: pid:(\d+) session:(\d+) (.+?) taskPort:"
)

# "request entry decodeDb (pid:90355 session:100025)"
_REQUEST_RE = re.compile(
    r"request entry (\w+) \(pid:(\d+) session:(\d+)\)"
)

# "client release: 76857"
_RELEASE_RE = re.compile(r"client release: (\d+)")


def parse_compact_line(line: str) -> Event | None:
    """Parse a single compact-format log line into an Event, or None if not relevant."""
    # Extract timestamp (first field in compact format)
    # Format: "2026-02-26 16:22:41.954 Db securityd[675:28e2] ..."
    ts_match = re.match(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)", line)
    ts = ts_match.group(1) if ts_match else ""

    m = _CLIENT_RE.search(line)
    if m:
        return ClientConnection(
            timestamp=ts,
            pid=int(m.group(1)),
            session=int(m.group(2)),
            process_path=m.group(3),
        )

    m = _REQUEST_RE.search(line)
    if m:
        return KeychainOperation(
            timestamp=ts,
            pid=int(m.group(2)),
            operation=m.group(1),
            session=int(m.group(3)),
        )

    m = _RELEASE_RE.search(line)
    if m:
        return ClientDisconnect(timestamp=ts, pid=int(m.group(1)))

    return None


# --- Log stream process management ---

# The log predicate that captures both client connections and operations
LOG_PREDICATE = (
    'subsystem == "com.apple.securityd"'
    ' AND (category == "SecServer" OR category == "SecServer v1")'
)


def build_log_command() -> list[str]:
    """Build the `log stream` command."""
    return [
        "log", "stream",
        "--predicate", LOG_PREDICATE,
        "--style", "compact",
        "--level", "debug",
    ]


class KeychainMonitor:
    """Streams securityd logs and dispatches parsed events to a callback.

    Usage::

        def on_event(event):
            print(event.describe())

        monitor = KeychainMonitor(on_event)
        monitor.start()
        # ... later ...
        monitor.stop()
    """

    def __init__(self, callback: Callable[[Event], None]) -> None:
        self._callback = callback
        self._process: subprocess.Popen | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """Start the log stream in a background thread."""
        if self.running:
            return

        self._stop_event.clear()
        cmd = build_log_command()
        self._process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,  # line-buffered
        )
        self._thread = threading.Thread(target=self._read_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Stop the log stream."""
        self._stop_event.set()
        if self._process:
            self._process.terminate()
            try:
                self._process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._process.kill()  # type: ignore[unreachable]
            self._process = None
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None

    def _read_loop(self) -> None:
        """Read lines from the log stream and dispatch events."""
        assert self._process is not None
        assert self._process.stdout is not None

        for line in self._process.stdout:
            if self._stop_event.is_set():
                break
            line = line.rstrip("\n")
            event = parse_compact_line(line)
            if event is not None:
                self._callback(event)
