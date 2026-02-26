# Keychain Watcher

A macOS command-line tool that monitors Keychain activity in realtime by
streaming `securityd` logs. It identifies which processes are making Keychain
calls and what operations they perform — useful for debugging which application
is deleting/recreating shared Keychain entries.

## The Problem

Several Microsoft developer tools share a Keychain entry for accessing developer
services. One or more of them appears to delete and recreate the entry rather than
updating it, which causes other tools to lose their access. This tool watches
Keychain system calls in realtime to identify the culprit.

## Requirements

- macOS (uses the `log stream` command to monitor `securityd`)
- Python 3.9+
- The `log stream` command with `--level debug` may require `sudo` for full
  visibility into securityd internals

## Usage

```bash
# Watch all Keychain activity (may need sudo for debug-level logs)
sudo uv run python -m keychain_watcher

# Filter to only show activity from Microsoft processes
sudo uv run python -m keychain_watcher --process Microsoft

# Quiet mode — only show mutating operations (writes, encrypts, ACL changes)
sudo uv run python -m keychain_watcher --process Microsoft --quiet

# Verbose mode — include setup/handshake noise and disconnects
sudo uv run python -m keychain_watcher --verbose

# Log to a file for later analysis
sudo uv run python -m keychain_watcher --process Microsoft --log-file watch.log
```

### Options

| Flag | Description | Default |
|------|-------------|---------|
| `--process` / `-p` | Filter to processes whose path contains this string | *(all processes)* |
| `--log-file` / `-l` | Also write logs to this file | *(stdout only)* |
| `--verbose` / `-v` | Show all events including setup noise and disconnects | `false` |
| `--quiet` / `-q` | Only show mutating operations (generateKey, encrypt, etc.) | `false` |

Press `Ctrl+C` to stop. A summary of observed activity is printed on exit.

## How It Works

1. Streams `log stream --predicate 'subsystem == "com.apple.securityd"'` in
   realtime to capture all Keychain-related system activity
2. Parses `securityd` log events to extract:
   - **Client connections**: which process (full path + PID) connected
   - **Operations**: what each process requested (decodeDb, generateKey,
     encrypt, changeAcl, postNotification, etc.)
   - **Disconnections**: when a process releases its Keychain connection
3. Correlates operations back to the originating process by PID
4. On exit, prints a summary of operations grouped by process and by type

### What to look for

- **`generateKey` + `encrypt` + `changeAcl`**: This sequence indicates a
  Keychain item is being created (written with a new encryption key and ACL)
- **`postNotification`**: Fired after a Keychain item is added or deleted
- **`releaseDb`**: The process is done with its Keychain session
- Look at which process paths appear around these operations to identify
  the tool that's doing the delete+recreate

### Example output

```
Monitoring Keychain activity via securityd logs (filter: 'Microsoft')
Requires debug-level log access (may need sudo).
Press Ctrl+C to stop.

[2026-02-26 16:27:09.162] CLIENT  pid=42480  Electron (/Applications/Visual Studio Code.app/Contents/MacOS/Electron)
[2026-02-26 16:27:09.174] OP      pid=42480 (Electron)  generateKey
[2026-02-26 16:27:09.176] OP      pid=42480 (Electron)  encodeKey
[2026-02-26 16:27:09.178] OP      pid=42480 (Electron)  encrypt
[2026-02-26 16:27:09.178] OP      pid=42480 (Electron)  changeAcl
[2026-02-26 16:27:09.189] OP      pid=42480 (Electron)  postNotification

=================================================================
Session summary
  Duration:        5.2 minutes
  Connections:     12
  Operations:      47

  Operations by process:
    Electron                                    23
    com.microsoft.Excel                          8

  Operations by type:
    decodeDb                                    12
    authenticateDb                              12
    generateKey                                  4 ⚠️
    encodeKey                                    4 ⚠️
    encrypt                                      4 ⚠️
    changeAcl                                    4 ⚠️
    postNotification                             3
=================================================================
```

## License

MIT
