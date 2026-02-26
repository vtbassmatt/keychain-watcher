"""CLI entry point — realtime Keychain activity monitor.

Streams securityd logs to show which processes are making Keychain calls
and what operations they perform.  Optionally filters to a specific
process name pattern.
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
from collections import Counter
from datetime import datetime, timezone

from keychain_watcher.monitor import (
    ClientConnection,
    ClientDisconnect,
    Event,
    KeychainMonitor,
    KeychainOperation,
    resolve_pid,
)

logger = logging.getLogger("keychain-watcher")

# Operations that indicate keychain item mutation (vs. read-only / setup)
MUTATING_OPS = frozenset({
    "generateKey", "encodeKey", "encrypt", "decrypt",
    "changeAcl", "setAcl",
})

# Operations that are low-level setup noise
SETUP_OPS = frozenset({
    "queryServerVersion", "verifyPrivileged2", "setupWithBootstrap",
    "decodeDb", "authenticateDb",
})


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="keychain-watcher",
        description=(
            "Monitor macOS Keychain activity in realtime by streaming securityd logs. "
            "Shows which processes connect to the Keychain and what operations they perform."
        ),
    )
    p.add_argument(
        "-p",
        "--process",
        default=None,
        help="Only show events from processes whose path contains this string (case-insensitive).",
    )
    p.add_argument(
        "-l",
        "--log-file",
        default=None,
        help="Also write logs to this file.",
    )
    p.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show all operations including setup/handshake noise.",
    )
    p.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Only show mutating operations (generateKey, encrypt, changeAcl, etc.).",
    )
    return p


def _setup_logging(log_file: str | None) -> None:
    fmt = "%(message)s"
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    if log_file:
        handlers.append(logging.FileHandler(log_file))
    logging.basicConfig(level=logging.INFO, format=fmt, handlers=handlers)


class WatchSession:
    """Tracks state across the monitoring session."""

    def __init__(
        self,
        process_filter: str | None = None,
        verbose: bool = False,
        quiet: bool = False,
    ) -> None:
        self.process_filter = process_filter.lower() if process_filter else None
        self.verbose = verbose
        self.quiet = quiet

        # PID → process path mapping (built from ClientConnection events
        # and supplemented by ps lookups for PIDs seen without a prior connection)
        self.process_map: dict[int, str] = {}
        # PIDs we already tried (and failed) to resolve, to avoid repeated lookups
        self._unresolvable_pids: set[int] = set()

        # Counters for the summary
        self.connections: list[ClientConnection] = []
        self.operations: list[KeychainOperation] = []
        self.op_counts: Counter[str] = Counter()
        self.process_op_counts: Counter[str] = Counter()

        self.start_time = datetime.now(timezone.utc)

    def _matches_filter(self, process_path: str) -> bool:
        if self.process_filter is None:
            return True
        return self.process_filter in process_path.lower()

    def _ensure_resolved(self, pid: int) -> str:
        """Return the process path for *pid*, using ps as a fallback.

        Populates ``self.process_map`` so later lookups are instant.
        """
        if pid in self.process_map:
            return self.process_map[pid]
        if pid not in self._unresolvable_pids:
            path = resolve_pid(pid)
            if path:
                self.process_map[pid] = path
                return path
            self._unresolvable_pids.add(pid)
        return "unknown"

    def _pid_matches_filter(self, pid: int) -> bool:
        if self.process_filter is None:
            return True
        path = self._ensure_resolved(pid)
        return self.process_filter in path.lower()

    def handle_event(self, event: Event) -> None:
        """Process a single event from the monitor."""
        if isinstance(event, ClientConnection):
            self.process_map[event.pid] = event.process_path
            self.connections.append(event)

            if self._matches_filter(event.process_path):
                logger.info(event.describe())

        elif isinstance(event, KeychainOperation):
            self._ensure_resolved(event.pid)
            self.operations.append(event)
            proc_name = self.process_map.get(event.pid, "unknown")
            short_name = proc_name.rsplit("/", 1)[-1]
            self.op_counts[event.operation] += 1
            self.process_op_counts[short_name] += 1

            if not self._pid_matches_filter(event.pid):
                return

            # Filter based on verbosity
            if self.quiet and event.operation not in MUTATING_OPS:
                return
            if not self.verbose and event.operation in SETUP_OPS:
                return

            logger.info(event.describe(self.process_map))

        elif isinstance(event, ClientDisconnect):
            self._ensure_resolved(event.pid)
            if self._pid_matches_filter(event.pid):
                if self.verbose:
                    logger.info(event.describe(self.process_map))

    def print_summary(self) -> None:
        elapsed = datetime.now(timezone.utc) - self.start_time
        minutes = elapsed.total_seconds() / 60

        logger.info("")
        logger.info("=" * 65)
        logger.info("Session summary")
        logger.info(f"  Duration:        {minutes:.1f} minutes")
        logger.info(f"  Connections:     {len(self.connections)}")
        logger.info(f"  Operations:      {len(self.operations)}")

        if self.process_op_counts:
            logger.info("")
            logger.info("  Operations by process:")
            for proc, count in self.process_op_counts.most_common(15):
                logger.info(f"    {proc:40s} {count:>5}")

        if self.op_counts:
            logger.info("")
            logger.info("  Operations by type:")
            for op, count in self.op_counts.most_common(15):
                marker = " ⚠️" if op in MUTATING_OPS else ""
                logger.info(f"    {op:40s} {count:>5}{marker}")

        logger.info("=" * 65)


def main(argv: list[str] | None = None) -> None:
    parser = _build_parser()
    args = parser.parse_args(argv)

    _setup_logging(args.log_file)

    filt_desc = f" (filter: {args.process!r})" if args.process else ""
    logger.info(f"Monitoring Keychain activity via securityd logs{filt_desc}")
    logger.info("Requires debug-level log access (may need sudo).")
    logger.info("Press Ctrl+C to stop.\n")

    session = WatchSession(
        process_filter=args.process,
        verbose=args.verbose,
        quiet=args.quiet,
    )

    monitor = KeychainMonitor(session.handle_event)
    running = True

    def _handle_signal(signum: int, frame: object) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    monitor.start()

    # Block until signal
    import time
    while running:
        time.sleep(0.5)

    monitor.stop()
    session.print_summary()


if __name__ == "__main__":
    main()
