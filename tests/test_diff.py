"""Tests for the diff / change detection module."""

from datetime import datetime, timezone

from keychain_watcher.diff import ChangeType, diff_snapshots
from keychain_watcher.keychain import KeychainEntry


def _entry(service: str, account: str, **kwargs) -> KeychainEntry:
    return KeychainEntry(service=service, account=account, label=service, **kwargs)


def _snap(*entries: KeychainEntry) -> dict[str, KeychainEntry]:
    return {e.key: e for e in entries}


def test_no_changes():
    a = _entry("svc", "acct")
    assert diff_snapshots(_snap(a), _snap(a)) == []


def test_detect_added():
    old = _snap()
    new = _snap(_entry("svc", "acct"))
    changes = diff_snapshots(old, new)
    assert len(changes) == 1
    assert changes[0].change_type == ChangeType.ADDED
    assert changes[0].entry.service == "svc"


def test_detect_removed():
    old = _snap(_entry("svc", "acct"))
    new = _snap()
    changes = diff_snapshots(old, new)
    assert len(changes) == 1
    assert changes[0].change_type == ChangeType.REMOVED


def test_detect_modified():
    t1 = datetime(2026, 1, 1, tzinfo=timezone.utc)
    t2 = datetime(2026, 1, 2, tzinfo=timezone.utc)
    old = _snap(_entry("svc", "acct", modified=t1))
    new = _snap(_entry("svc", "acct", modified=t2))
    changes = diff_snapshots(old, new)
    assert len(changes) == 1
    assert changes[0].change_type == ChangeType.MODIFIED
    assert changes[0].previous is not None
    assert changes[0].previous.modified == t1


def test_detect_delete_and_recreate():
    """Simulate the key scenario: an entry is deleted and recreated with a new cdat."""
    t_old = datetime(2026, 1, 1, tzinfo=timezone.utc)
    t_new = datetime(2026, 1, 2, tzinfo=timezone.utc)

    old = _snap(_entry("Microsoft.Developer.IdentityService", "MSALCache", created=t_old, modified=t_old))

    # After delete+recreate, cdat resets (this is the smoking gun)
    new = _snap(_entry("Microsoft.Developer.IdentityService", "MSALCache", created=t_new, modified=t_new))

    changes = diff_snapshots(old, new)
    assert len(changes) == 1
    assert changes[0].change_type == ChangeType.MODIFIED
    desc = changes[0].describe()
    assert "cdat:" in desc  # highlights the creation date changed


def test_multiple_changes():
    a = _entry("svcA", "acctA")
    b = _entry("svcB", "acctB")
    c = _entry("svcC", "acctC")
    old = _snap(a, b)
    new = _snap(b, c)
    changes = diff_snapshots(old, new)
    types = {c.change_type for c in changes}
    assert ChangeType.ADDED in types
    assert ChangeType.REMOVED in types


def test_describe_added():
    change = diff_snapshots(_snap(), _snap(_entry("svc", "acct")))[0]
    desc = change.describe()
    assert "ADDED" in desc
    assert "svc" in desc


def test_describe_removed():
    change = diff_snapshots(_snap(_entry("svc", "acct")), _snap())[0]
    desc = change.describe()
    assert "REMOVED" in desc
