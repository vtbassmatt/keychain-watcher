"""CLI entry point — polls the Keychain and logs changes."""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import time
from datetime import datetime, timezone

from keychain_watcher.diff import Change, diff_snapshots
from keychain_watcher.keychain import snapshot

logger = logging.getLogger("keychain-watcher")


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="keychain-watcher",
        description="Monitor macOS Keychain entries for changes.",
    )
    p.add_argument(
        "-s",
        "--service",
        default=None,
        help="Only watch entries whose service name contains this string (case-insensitive).",
    )
    p.add_argument(
        "-i",
        "--interval",
        type=float,
        default=5,
        help="Polling interval in seconds (default: 5).",
    )
    p.add_argument(
        "-l",
        "--log-file",
        default=None,
        help="Also write logs to this file.",
    )
    p.add_argument(
        "-k",
        "--keychain",
        default=None,
        help="Path to a specific keychain file (default: user's default keychain).",
    )
    p.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show full entry details on every change.",
    )
    return p


def _setup_logging(log_file: str | None, verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    fmt = "%(message)s"

    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    if log_file:
        handlers.append(logging.FileHandler(log_file))

    logging.basicConfig(level=level, format=fmt, handlers=handlers)


def _print_summary(all_changes: list[Change], start: datetime) -> None:
    elapsed = datetime.now(timezone.utc) - start
    minutes = elapsed.total_seconds() / 60

    logger.info("")
    logger.info("=" * 60)
    logger.info("Session summary")
    logger.info(f"  Duration:    {minutes:.1f} minutes")
    logger.info(f"  Total changes detected: {len(all_changes)}")

    if all_changes:
        from collections import Counter
        by_type = Counter(c.change_type.value for c in all_changes)
        for ct, n in sorted(by_type.items()):
            logger.info(f"    {ct}: {n}")

        # Highlight entries that were removed then re-added (delete+recreate)
        removed_keys = {c.entry.key for c in all_changes if c.change_type.value == "REMOVED"}
        added_keys = {c.entry.key for c in all_changes if c.change_type.value == "ADDED"}
        recreated = removed_keys & added_keys
        if recreated:
            logger.info("")
            logger.info("  ⚠️  Entries that were REMOVED then re-ADDED (possible delete+recreate):")
            for key in sorted(recreated):
                svc, acct = key.split("||", 1)
                logger.info(f"    service={svc!r}  account={acct!r}")

        # Highlight entries whose creation date changed (another smoking gun)
        cdat_changes = [
            c for c in all_changes
            if c.change_type.value == "MODIFIED"
            and c.previous is not None
            and c.entry.created != c.previous.created
        ]
        if cdat_changes:
            logger.info("")
            logger.info("  ⚠️  Entries whose creation date changed (likely deleted and recreated):")
            for c in cdat_changes:
                logger.info(f"    service={c.entry.service!r}  account={c.entry.account!r}")

    logger.info("=" * 60)


def main(argv: list[str] | None = None) -> None:
    parser = _build_parser()
    args = parser.parse_args(argv)

    _setup_logging(args.log_file, args.verbose)

    svc_desc = f" (filter: {args.service!r})" if args.service else ""
    logger.info(f"Watching keychain entries{svc_desc}, polling every {args.interval}s")
    logger.info("Press Ctrl+C to stop.\n")

    # Take initial snapshot
    try:
        current = snapshot(keychain_path=args.keychain, service_filter=args.service)
    except Exception as e:
        logger.error(f"Failed to read keychain: {e}")
        sys.exit(1)

    logger.info(f"Initial snapshot: {len(current)} entries")
    if args.verbose:
        for entry in current.values():
            logger.debug(f"  {entry.summary()}")
    logger.info("")

    all_changes: list[Change] = []
    start = datetime.now(timezone.utc)
    running = True

    def _handle_signal(signum: int, frame: object) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    while running:
        time.sleep(args.interval)
        if not running:
            break

        try:
            new = snapshot(keychain_path=args.keychain, service_filter=args.service)
        except Exception as e:
            logger.warning(f"Snapshot failed (will retry): {e}")
            continue

        changes = diff_snapshots(current, new)
        if changes:
            for change in changes:
                logger.info(change.describe())
                if args.verbose and change.entry:
                    logger.debug(f"    → {change.entry.summary()}")
            all_changes.extend(changes)

        current = new

    _print_summary(all_changes, start)


if __name__ == "__main__":
    main()
