# MiniIndex

Ultra-lightweight headless NTFS `$MFT` / USN Journal file indexer written in **zero-dependency Rust** with Named Pipe IPC and Windows Service support.

Designed as a tiny drop-in backend for [MiniSpotlight](https://github.com/kurizachi/MiniSpotlight), keeping a minimal memory footprint (~35 MB index RAM for ~700,000 entries) with fast startup and live NTFS change tracking.

## Features

- **Zero external crates** — pure Rust + direct Win32 syscalls (`CreateFileW`, `DeviceIoControl`, `ReadFile`, Named Pipes, Service Control Manager).
- **Direct raw NTFS `$MFT` parser** — reads `$MFT` Record #0 data runs, applies USA fixups, and parses all non-DOS `$FILE_NAME` attributes so every NTFS hardlink (e.g. `C:\Windows\explorer.exe`, Cargo hardlinks) is indexed accurately. Automatically falls back to `FSCTL_ENUM_USN_DATA` if raw parsing fails.
- **Compact memory footprint** — 16-byte FRN-sorted `Entry` records (O(log N) binary-search parent lookups with zero directory `HashMap` RAM) + deduplicated UTF-8 filename arena (~35 MB index RAM for ~700,000 entries).
- **Instant startup & live updates** — atomic binary cache (`mini-index.db`) loads in **~32 ms** and replays missed changes from the NTFS USN Journal. Background daemon watches `CREATE | DELETE | RENAME_NEW_NAME` events in real time.
- **Fast 2-stage search** — 64-bit character-presence bitmask prefilter + tier-based early-exit selection (`exact/stem` → `prefix` → `substring`) so even 1–2 letter queries return in milliseconds.
- **Named Pipe IPC & Windows Service** — exposes `\\.\pipe\MiniIndex` (with SDDL allowing non-elevated desktop clients to connect) and supports running as a background Windows Service (`--service`).

## Usage

> **Note:** Opening `\\.\C:` to read NTFS `$MFT` / USN Journal requires **Administrator** privileges.

```powershell
# Load cache (or build MFT), catch up USN, and run queries
mini-index.exe alacritty explorer.exe

# Compare counts, latency, and exact path overlap against Everything IPC
mini-index.exe --compare alacritty mini-spotlight explorer.exe

# Run Named Pipe server (\\.\pipe\MiniIndex) with live USN updates
mini-index.exe --daemon

# Watch live NTFS creates/renames/deletes in the console
mini-index.exe --watch

# Force a fresh MFT scan and overwrite mini-index.db
mini-index.exe --rebuild

# Register as a Windows Service (run from elevated PowerShell)
sc.exe create MiniIndex binPath= "\"C:\path\to\mini-index.exe\" --service" start= auto
sc.exe start MiniIndex
```

## Named Pipe Protocol

Clients connect to `\\.\pipe\MiniIndex`, write a single UTF-8 line, and read until EOF:

```text
Request : <max_results>\t<user_profile_lower>\t<query>\n
Response: <D|F>\t<score>\t<full_path>\n
```

## Building

```powershell
cargo test
cargo build --release
```

The standalone binary is produced at `target/release/mini-index.exe` (~369 KB).

## Project Structure

```text
src/
├── main.rs     # CLI modes (--daemon, --service, --compare, --watch, --rebuild)
├── ntfs.rs     # Raw NTFS $MFT parser, USA fixups, data runs & USN Journal reader
├── index.rs    # Deduplicated compact index, bitmask search, ranking & disk cache
├── pipe.rs     # Named Pipe server (SDDL) & Windows Service Control Manager host
└── compare.rs  # Ground-truth Everything WM_COPYDATA IPC comparator
```

## License

[MIT](LICENSE)
