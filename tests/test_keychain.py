"""Tests for the keychain snapshot / parser module."""

from keychain_watcher.keychain import parse_dump


SAMPLE_DUMP = '''\
keychain: "/Users/test/Library/Keychains/login.keychain-db"
version: 512
class: "genp"
attributes:
    0x00000007 <blob>="Microsoft Teams Safe Storage"
    0x00000008 <blob>=<NULL>
    "acct"<blob>="Microsoft Teams"
    "cdat"<timedate>=0x32303236303231383231313030385A00  "20260218211008Z\\000"
    "crtr"<uint32>=<NULL>
    "cusi"<sint32>=<NULL>
    "desc"<blob>=<NULL>
    "gena"<blob>=<NULL>
    "icmt"<blob>=<NULL>
    "invi"<sint32>=<NULL>
    "mdat"<timedate>=0x32303236303231383231313030385A00  "20260218211008Z\\000"
    "nega"<sint32>=<NULL>
    "prot"<blob>=<NULL>
    "scrp"<sint32>=<NULL>
    "svce"<blob>="Microsoft Teams Safe Storage"
    "type"<uint32>=<NULL>
keychain: "/Users/test/Library/Keychains/login.keychain-db"
version: 512
class: "genp"
attributes:
    0x00000007 <blob>="com.apple.assistant"
    0x00000008 <blob>=<NULL>
    "acct"<blob>="Siri Global - User Identifier"
    "cdat"<timedate>=0x32303236303231383230353332335A00  "20260218205323Z\\000"
    "crtr"<uint32>=<NULL>
    "cusi"<sint32>=<NULL>
    "desc"<blob>=<NULL>
    "gena"<blob>=<NULL>
    "icmt"<blob>=<NULL>
    "invi"<sint32>=<NULL>
    "mdat"<timedate>=0x32303236303231383230353332335A00  "20260218205323Z\\000"
    "nega"<sint32>=<NULL>
    "prot"<blob>=<NULL>
    "scrp"<sint32>=<NULL>
    "svce"<blob>="com.apple.assistant"
    "type"<uint32>=<NULL>
keychain: "/Users/test/Library/Keychains/login.keychain-db"
version: 512
class: 0x0000000F 
attributes:
    0x00000000 <uint32>=0x0000000F 
    0x00000001 <blob>="<key>"
'''


def test_parse_dump_finds_genp_entries():
    entries = parse_dump(SAMPLE_DUMP)
    assert len(entries) == 2


def test_parse_dump_extracts_fields():
    entries = parse_dump(SAMPLE_DUMP)
    teams = [e for e in entries if "Teams" in e.service][0]
    assert teams.service == "Microsoft Teams Safe Storage"
    assert teams.account == "Microsoft Teams"
    assert teams.label == "Microsoft Teams Safe Storage"
    assert teams.created is not None
    assert teams.created.year == 2026
    assert teams.modified is not None


def test_parse_dump_ignores_non_genp():
    entries = parse_dump(SAMPLE_DUMP)
    # The third block is class 0x0000000F (a key), should be skipped
    services = [e.service for e in entries]
    assert all(s != "" for s in services)


def test_entry_key():
    entries = parse_dump(SAMPLE_DUMP)
    teams = [e for e in entries if "Teams" in e.service][0]
    assert teams.key == "Microsoft Teams Safe Storage||Microsoft Teams"
