"""Detect changes between two keychain snapshots."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum

from keychain_watcher.keychain import KeychainEntry


class ChangeType(Enum):
    ADDED = "ADDED"
    REMOVED = "REMOVED"
    MODIFIED = "MODIFIED"


@dataclass(frozen=True)
class Change:
    """A single detected change between two snapshots."""

    change_type: ChangeType
    timestamp: datetime
    entry: KeychainEntry
    previous: KeychainEntry | None = None  # only set for MODIFIED

    def describe(self) -> str:
        """Human-readable description of the change."""
        ts = self.timestamp.strftime("%Y-%m-%d %H:%M:%S")
        svc = self.entry.service
        acct = self.entry.account

        if self.change_type == ChangeType.ADDED:
            line = f"[{ts}] ADDED    service={svc!r}  account={acct!r}"
            if self.entry.created:
                line += f"  created={self.entry.created.isoformat()}"
            return line

        if self.change_type == ChangeType.REMOVED:
            return f"[{ts}] REMOVED  service={svc!r}  account={acct!r}"

        # MODIFIED — show what changed
        assert self.previous is not None
        diffs: list[str] = []
        if self.entry.modified != self.previous.modified:
            diffs.append(
                f"mdat: {_fmt_ts(self.previous.modified)} → {_fmt_ts(self.entry.modified)}"
            )
        if self.entry.created != self.previous.created:
            diffs.append(
                f"cdat: {_fmt_ts(self.previous.created)} → {_fmt_ts(self.entry.created)}"
            )
        if self.entry.label != self.previous.label:
            diffs.append(f"label: {self.previous.label!r} → {self.entry.label!r}")
        if self.entry.description != self.previous.description:
            diffs.append(
                f"desc: {self.previous.description!r} → {self.entry.description!r}"
            )
        if self.entry.generic_attr != self.previous.generic_attr:
            diffs.append(
                f"gena: {self.previous.generic_attr!r} → {self.entry.generic_attr!r}"
            )
        detail = ", ".join(diffs) if diffs else "metadata changed"
        return f"[{ts}] MODIFIED service={svc!r}  account={acct!r}  ({detail})"


def _fmt_ts(dt: datetime | None) -> str:
    return dt.isoformat() if dt else "None"


def diff_snapshots(
    old: dict[str, KeychainEntry],
    new: dict[str, KeychainEntry],
) -> list[Change]:
    """Compare two snapshots and return a list of changes.

    Each snapshot is a dict mapping entry keys to KeychainEntry objects
    (as returned by keychain.snapshot()).
    """
    now = datetime.now(timezone.utc)
    changes: list[Change] = []

    old_keys = set(old)
    new_keys = set(new)

    # Removed entries
    for key in sorted(old_keys - new_keys):
        changes.append(Change(ChangeType.REMOVED, now, old[key]))

    # Added entries
    for key in sorted(new_keys - old_keys):
        changes.append(Change(ChangeType.ADDED, now, new[key]))

    # Possibly modified entries
    for key in sorted(old_keys & new_keys):
        if old[key] != new[key]:
            changes.append(Change(ChangeType.MODIFIED, now, new[key], old[key]))

    return changes
