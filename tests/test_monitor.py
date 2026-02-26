"""Tests for the realtime monitor log parser."""

from keychain_watcher.monitor import (
    ClientConnection,
    ClientDisconnect,
    KeychainOperation,
    parse_compact_line,
    resolve_pid,
)


# Sample log lines captured from real securityd output
CLIENT_NEW_LINE = (
    '2026-02-26 16:22:41.961 Db securityd[675:36fc2] [com.apple.securityd:SecServer]'
    ' 0xcbee8ed80 client new: pid:76857 session:100025'
    ' /usr/bin/security taskPort:33927 bootstrapPort:18691 uid:501 gid:20'
)

REQUEST_ENTRY_LINE = (
    '2026-02-26 16:22:41.963 Db securityd[675:28e2] [com.apple.securityd:SecServer v1]'
    ' request entry decodeDb (pid:76857 session:100025)'
)

GENERATE_KEY_LINE = (
    '2026-02-26 16:22:58.510 Db securityd[675:36fc2] [com.apple.securityd:SecServer v1]'
    ' request entry generateKey (pid:90358 session:100025)'
)

ENCRYPT_LINE = (
    '2026-02-26 16:22:58.876 Db securityd[675:28e2] [com.apple.securityd:SecServer v1]'
    ' request entry encrypt (pid:90358 session:100025)'
)

CHANGE_ACL_LINE = (
    '2026-02-26 16:22:58.877 Db securityd[675:2eef3] [com.apple.securityd:SecServer v1]'
    ' request entry changeAcl (pid:90358 session:100025)'
)

CLIENT_RELEASE_LINE = (
    '2026-02-26 16:22:42.009 Db securityd[675:28e2] [com.apple.securityd:SecServer]'
    ' 0xcbee8ed80 client release: 76857'
)

RETURN_LINE = (
    '2026-02-26 16:22:41.963 Db securityd[675:28e2] [com.apple.securityd:SecServer v1]'
    ' request return: 0'
)

NEW_CONNECTION_LINE = (
    '2026-02-26 16:22:41.961 Db securityd[675:28e2] [com.apple.securityd:SecServer]'
    ' New client connection 0xcbf162080: 35075 501'
)

MICROSOFT_CLIENT = (
    '2026-02-26 16:22:58.498 Db securityd[675:36fc2] [com.apple.securityd:SecServer]'
    ' 0xcbee8e300 client new: pid:12345 session:100025'
    ' /Applications/Visual Studio Code.app/Contents/MacOS/Electron'
    ' taskPort:33811 bootstrapPort:18691 uid:501 gid:20'
)


class TestParseClientNew:
    def test_parses_client_connection(self):
        event = parse_compact_line(CLIENT_NEW_LINE)
        assert isinstance(event, ClientConnection)
        assert event.pid == 76857
        assert event.process_path == "/usr/bin/security"
        assert event.session == 100025

    def test_extracts_timestamp(self):
        event = parse_compact_line(CLIENT_NEW_LINE)
        assert isinstance(event, ClientConnection)
        assert event.timestamp == "2026-02-26 16:22:41.961"

    def test_parses_application_path(self):
        event = parse_compact_line(MICROSOFT_CLIENT)
        assert isinstance(event, ClientConnection)
        assert event.pid == 12345
        assert "Visual Studio Code" in event.process_path

    def test_describe_shows_process_name(self):
        event = parse_compact_line(CLIENT_NEW_LINE)
        assert isinstance(event, ClientConnection)
        desc = event.describe()
        assert "security" in desc
        assert "76857" in desc
        assert "CLIENT" in desc


class TestParseRequestEntry:
    def test_parses_operation(self):
        event = parse_compact_line(REQUEST_ENTRY_LINE)
        assert isinstance(event, KeychainOperation)
        assert event.operation == "decodeDb"
        assert event.pid == 76857

    def test_parses_generate_key(self):
        event = parse_compact_line(GENERATE_KEY_LINE)
        assert isinstance(event, KeychainOperation)
        assert event.operation == "generateKey"
        assert event.pid == 90358

    def test_parses_encrypt(self):
        event = parse_compact_line(ENCRYPT_LINE)
        assert isinstance(event, KeychainOperation)
        assert event.operation == "encrypt"

    def test_parses_change_acl(self):
        event = parse_compact_line(CHANGE_ACL_LINE)
        assert isinstance(event, KeychainOperation)
        assert event.operation == "changeAcl"

    def test_describe_with_process_map(self):
        event = parse_compact_line(REQUEST_ENTRY_LINE)
        assert isinstance(event, KeychainOperation)
        process_map = {76857: "/usr/bin/security"}
        desc = event.describe(process_map)
        assert "decodeDb" in desc
        assert "security" in desc


class TestParseClientRelease:
    def test_parses_disconnect(self):
        event = parse_compact_line(CLIENT_RELEASE_LINE)
        assert isinstance(event, ClientDisconnect)
        assert event.pid == 76857


class TestParseIrrelevantLines:
    def test_return_line_is_none(self):
        assert parse_compact_line(RETURN_LINE) is None

    def test_new_connection_line_is_none(self):
        assert parse_compact_line(NEW_CONNECTION_LINE) is None

    def test_empty_line_is_none(self):
        assert parse_compact_line("") is None

    def test_garbage_is_none(self):
        assert parse_compact_line("some random text") is None


class TestResolvePid:
    def test_resolves_launchd(self):
        # PID 1 is always launchd on macOS
        path = resolve_pid(1)
        assert path is not None
        assert "launchd" in path

    def test_returns_none_for_invalid_pid(self):
        # PID 0 or a very large PID should not resolve
        assert resolve_pid(9999999) is None
