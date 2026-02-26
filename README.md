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
python -m keychain_watcher --service "Microsoft" --interval 2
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

## License

MIT
