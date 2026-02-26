"""Query the macOS Keychain and parse entries into structured data."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass(frozen=True)
class KeychainEntry:
    """A single generic-password entry from the Keychain."""

    service: str
    account: str
    label: str  # 0x00000007 human-readable label
    created: datetime | None = None
    modified: datetime | None = None
    description: str = ""
    comment: str = ""
    creator: str = ""
    generic_attr: str = ""

    @property
    def key(self) -> str:
        """Stable identity for diffing — (service, account) pair."""
        return f"{self.service}||{self.account}"

    def summary(self) -> str:
        """One-line human-readable summary."""
        parts = [f'service="{self.service}"', f'account="{self.account}"']
        if self.created:
            parts.append(f"created={self.created.isoformat()}")
        if self.modified:
            parts.append(f"modified={self.modified.isoformat()}")
        return "  ".join(parts)


# Pattern for the timestamp strings inside security output, e.g.
#   "20260218205323Z\000"
_TIMEDATE_RE = re.compile(r'"(\d{4}\d{2}\d{2}\d{2}\d{2}\d{2}Z)\\000"')

# Pattern for a quoted blob value, e.g.  "svce"<blob>="some value"
_BLOB_RE = re.compile(r'^    "(\w+)"<blob>="(.*)"$')

# Pattern for a NULL blob, e.g.  "acct"<blob>=<NULL>
_BLOB_NULL_RE = re.compile(r'^    "(\w+)"<blob>=<NULL>$')

# Pattern for the label line, e.g.  0x00000007 <blob>="Microsoft Teams Safe Storage"
_LABEL_RE = re.compile(r'^    0x00000007 <blob>="(.*)"$')

# Pattern for a timedate attribute
_TIMEDATE_ATTR_RE = re.compile(r'^    "(\w+)"<timedate>=')


def _parse_timestamp(line: str) -> datetime | None:
    """Extract a datetime from a timedate attribute line."""
    m = _TIMEDATE_RE.search(line)
    if not m:
        return None
    raw = m.group(1)  # e.g. "20260218205323Z"
    return datetime.strptime(raw, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)


def parse_dump(text: str) -> list[KeychainEntry]:
    """Parse the output of `security dump-keychain` into KeychainEntry objects.

    Only parses generic password entries (class: "genp").
    """
    entries: list[KeychainEntry] = []
    blocks = text.split("keychain: ")

    for block in blocks:
        if 'class: "genp"' not in block:
            continue

        attrs: dict[str, str] = {}
        label = ""
        cdat: datetime | None = None
        mdat: datetime | None = None

        for line in block.splitlines():
            # Label (0x00000007)
            lm = _LABEL_RE.match(line)
            if lm:
                label = lm.group(1)
                continue

            # Timedate attributes
            if _TIMEDATE_ATTR_RE.match(line):
                key_match = re.match(r'^    "(\w+)"', line)
                if key_match:
                    key = key_match.group(1)
                    ts = _parse_timestamp(line)
                    if key == "cdat":
                        cdat = ts
                    elif key == "mdat":
                        mdat = ts
                continue

            # Blob attributes
            bm = _BLOB_RE.match(line)
            if bm:
                attrs[bm.group(1)] = bm.group(2)
                continue

            # NULL blobs — record as empty string
            bn = _BLOB_NULL_RE.match(line)
            if bn:
                attrs.setdefault(bn.group(1), "")

        service = attrs.get("svce", "")
        account = attrs.get("acct", "")

        entries.append(
            KeychainEntry(
                service=service,
                account=account,
                label=label,
                created=cdat,
                modified=mdat,
                description=attrs.get("desc", ""),
                comment=attrs.get("icmt", ""),
                creator=attrs.get("crtr", ""),
                generic_attr=attrs.get("gena", ""),
            )
        )

    return entries


def dump_keychain(keychain_path: str | None = None) -> str:
    """Run `security dump-keychain` and return the raw output."""
    cmd = ["security", "dump-keychain"]
    if keychain_path:
        cmd.append(keychain_path)
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    result.check_returncode()
    return result.stdout


def snapshot(
    keychain_path: str | None = None,
    service_filter: str | None = None,
) -> dict[str, KeychainEntry]:
    """Take a snapshot of the Keychain, returning entries keyed by their identity.

    If *service_filter* is given, only entries whose service name contains
    that substring (case-insensitive) are included.
    """
    raw = dump_keychain(keychain_path)
    entries = parse_dump(raw)

    if service_filter:
        filt = service_filter.lower()
        entries = [e for e in entries if filt in e.service.lower()]

    return {e.key: e for e in entries}
