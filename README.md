# Keychain Watcher

A macOS command-line tool that monitors Keychain entries for changes. Useful for
debugging which application is deleting/recreating shared Keychain entries instead
of updating them in place.

## The Problem

Several Microsoft developer tools share a Keychain entry for accessing developer
services. One or more of them appears to delete and recreate the entry rather than
updating it, which causes other tools to lose their access. This tool watches for
and logs Keychain activity so you can narrow down the culprit.

## Requirements

- macOS (uses the `security` command-line tool)
- Python 3.9+

## Usage

```bash
# Watch all Microsoft-related keychain entries, polling every 2 seconds
uv run python -m keychain_watcher --service "Microsoft" --interval 2

# Watch a specific service and log to a file
uv run python -m keychain_watcher --service "Microsoft.Developer.IdentityService" --log-file watch.log

# Verbose mode — print full entry details on every change
uv run python -m keychain_watcher --service "Microsoft" --verbose
```

### Options

| Flag | Description | Default |
|------|-------------|---------|
| `--service` / `-s` | Filter entries whose service name contains this string | *(all entries)* |
| `--interval` / `-i` | Polling interval in seconds | `5` |
| `--log-file` / `-l` | Also write logs to this file | *(stdout only)* |
| `--keychain` / `-k` | Path to a specific keychain file | *(default keychain)* |
| `--verbose` / `-v` | Show full entry details on every change | `false` |

Press `Ctrl+C` to stop. A summary of observed changes is printed on exit.

## How It Works

1. Takes a snapshot of the Keychain (or a filtered subset) using `security dump-keychain`
2. Periodically re-snapshots and diffs against the previous state
3. Logs any additions, deletions, or modifications with timestamps and metadata
4. On exit, prints a summary of all changes observed during the session

### What to look for

The tool specifically highlights two patterns that indicate delete-and-recreate:

- **REMOVED then ADDED**: The same `(service, account)` pair disappears and reappears
  between polls. If the polling interval is short enough, you'll see both events.
- **Creation date changed**: If a `MODIFIED` event shows `cdat` changing, it means the
  entry was deleted and recreated between polls (an in-place update doesn't change `cdat`).

### Example output

```
Watching keychain entries (filter: 'Microsoft'), polling every 2.0s
Press Ctrl+C to stop.

Initial snapshot: 7 entries

[2026-02-26 21:15:03] REMOVED  service='Microsoft.Developer.IdentityService'  account='MSALCache'
[2026-02-26 21:15:05] ADDED    service='Microsoft.Developer.IdentityService'  account='MSALCache'  created=2026-02-26T21:15:04+00:00

============================================================
Session summary
  Duration:    2.3 minutes
  Total changes detected: 2
    ADDED: 1
    REMOVED: 1

  ⚠️  Entries that were REMOVED then re-ADDED (possible delete+recreate):
    service='Microsoft.Developer.IdentityService'  account='MSALCache'
============================================================
```

## License

MIT
