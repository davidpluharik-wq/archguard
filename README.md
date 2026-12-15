# archguard

[![CI](https://github.com/davidpluharik-wq/archguard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidpluharik-wq/archguard/actions/workflows/ci.yml)

Audit tar and zip archives offline before you extract them: flag path traversal, absolute
paths, symlink and hardlink escapes, setuid/setgid bits, duplicate entries, encryption,
unsupported entries and zip-bomb style limits. Python 3.9+, zero runtime dependencies
(stdlib `zipfile` and `tarfile` only).

Most archive tools unpack first and ask later. `archguard` reads archive metadata (and
symlink targets) without extracting anything, prints stable finding codes in text or JSON,
and exits non-zero when findings exist so CI or a package review can gate on it.

## What it does

- **Read-only metadata audit** of `.zip` and tar archives (plain `.tar`, `.tar.gz`,
  `.tar.bz2`, `.tar.xz`, auto-detected) without extracting, modifying or executing archive
  content.
- **Path checks**: `path-traversal` (`..` components, treating both `/` and `\` as
  separators), `absolute-path` (POSIX, Windows drive and UNC paths).
- **Link checks**: `symlink-escape` for zip symlinks and tar symlinks whose target resolves
  outside the extraction root, and `hardlink-escape` for tar hardlinks pointing outside.
- **Mode and metadata checks**: `setuid`, `duplicate-entry` (after normalizing separators,
  `.` segments and trailing slashes), `encrypted-entry`, and `unsupported-entry`.
- **Resource limits** (zip-bomb style): `too-many-entries`, `large-uncompressed` and
  `high-compression-ratio`, all configurable from the CLI.

## Quick start

```console
$ archguard audit examples/unsafe.zip
"../outside.txt": error [path-traversal] entry path contains a parent-directory segment
"/etc/passwd": error [absolute-path] entry path is absolute
"docs/readme.txt": warning [duplicate-entry] duplicate entry for path "docs/readme.txt" (first seen at entry 3)
"bin/run.sh": warning [setuid] entry has setuid or setgid mode 4755
"link": error [symlink-escape] symlink target "../../etc/shadow" escapes the archive root
"encrypted.txt": warning [encrypted-entry] entry is encrypted and cannot be inspected
"legacy.bin": warning [unsupported-entry] unsupported zip compression method 99
7 findings: 3 errors, 4 warnings
```

```console
$ archguard audit examples/unsafe.tar
"../escape.txt": error [path-traversal] entry path contains a parent-directory segment
"/root/.ssh/authorized_keys": error [absolute-path] entry path is absolute
"bin/tool": warning [setuid] entry has setuid or setgid mode 4755
"etc/app.conf": warning [duplicate-entry] duplicate entry for path "etc/app.conf" (first seen at entry 4)
"link": error [symlink-escape] symlink target "../outside" escapes the archive root
"hard": error [hardlink-escape] hardlink target "/etc/passwd" escapes the archive root
"dev/null": warning [unsupported-entry] unsupported tar entry type "3"
7 findings: 4 errors, 3 warnings
```

A clean archive prints `no findings` and exits 0:

```console
$ archguard audit examples/clean.zip
no findings
```

`examples/budget.zip` is clean under the default limits but triggers all three resource
checks when the thresholds are lowered:

```console
$ archguard audit examples/budget.zip
no findings
```

```console
$ archguard audit examples/budget.zip --max-entries 2 --max-uncompressed 200 --max-ratio 0.9
archive: warning [too-many-entries] archive has 3 entries (limit 2)
archive: warning [large-uncompressed] archive expands to 240 bytes (limit 200)
archive: warning [high-compression-ratio] compression ratio 1.00 exceeds limit 0.90
3 findings: 0 errors, 3 warnings
```

## Install

```sh
python -m pip install .
archguard --version   # archguard 0.1.0
```

Or run it straight from a checkout with `python -m archguard`.

## Commands

### `archguard audit ARCHIVE [--max-entries N] [--max-uncompressed BYTES] [--max-ratio RATIO] [--json]`

Reads one zip or tar archive and prints one line per finding:

```text
<quoted entry name or archive>: <severity> [<code>] <message>
```

Entry names are quoted with `"` and control characters escaped (`\n`, `\r`, `\t`, `\xNN`);
archive-level findings use the label `archive`. The last line is a summary such as
`7 findings: 3 errors, 4 warnings`, or `no findings` when nothing was reported.

`--json` (accepted before or after `audit`) prints the full result object with `archive`,
`format`, `entries`, `total_uncompressed`, `compressed_size`, `limits`, `findings` (each
with `code`, `severity`, `entry` and `message`) and `summary`. Example for the clean archive:

```json
{
  "archive": "examples/clean.zip",
  "format": "zip",
  "entries": 3,
  "total_uncompressed": 36,
  "compressed_size": 36,
  "limits": {
    "max_entries": 10000,
    "max_uncompressed": 1073741824,
    "max_ratio": 100.0
  },
  "findings": [],
  "summary": {
    "total": 0,
    "errors": 0,
    "warnings": 0,
    "by_code": {}
  }
}
```

`--version` prints `archguard 0.1.0`; `--help` and `archguard audit --help` list the
options.

## Finding codes

| Code | Severity | Scope | Meaning |
| --- | --- | --- | --- |
| `path-traversal` | error | entry | Any path component is exactly `..` (both `/` and `\` are separators). |
| `absolute-path` | error | entry | Entry path starts with `/`, a Windows drive prefix like `C:`, or a UNC path. |
| `symlink-escape` | error | entry | Zip or tar symlink target is absolute or resolves outside the archive root. |
| `hardlink-escape` | error | entry | Tar hardlink target is absolute or escapes the archive root. |
| `setuid` | warning | entry | Entry mode has setuid or setgid bits (`mode & 0o6000`). |
| `duplicate-entry` | warning | entry | Another entry already uses the same normalized path. |
| `encrypted-entry` | warning | entry | Zip entry has the encryption flag set and cannot be inspected. |
| `unsupported-entry` | warning | entry | Unsupported zip method or file mode, unsupported tar entry type, empty name, or unreadable symlink target. |
| `too-many-entries` | warning | archive | Archive has more entries than `--max-entries`. |
| `large-uncompressed` | warning | archive | Sum of entry sizes exceeds `--max-uncompressed` bytes. |
| `high-compression-ratio` | warning | archive | Uncompressed/compressed size ratio exceeds `--max-ratio`. |

Path rules in detail:

- Both `/` and `\` are treated as path separators for traversal, absolute and duplicate
  checks, so `..\win.txt` and `C:\x` are caught the same way as POSIX paths.
- Absolute means a leading `/`, a drive prefix such as `C:` (even relative like `C:x`), or
  a UNC prefix (`\\server\share`).
- Duplicate detection normalizes separators, repeated slashes, `.` segments and trailing
  slashes; `docs/`, `docs` and `./docs/` collide. The message names the entry index where
  the path was first seen.
- A symlink target is resolved lexically against the member's parent directory; absolute
  targets and targets that climb above the archive root are escapes. Hardlink targets are
  resolved from the root. Symlink targets that cannot be read (corrupt compressed data,
  unsupported method, encryption) are reported as warnings (`unsupported-entry` for read
  failures, `encrypted-entry` for encrypted entries) instead of crashing the audit.

## Limits and zip-bomb thresholds

| Limit | Default | Meaning |
| --- | --- | --- |
| `--max-entries` | `10000` | Maximum number of entries. |
| `--max-uncompressed` | `1073741824` (1 GiB) | Maximum total uncompressed bytes. |
| `--max-ratio` | `100.0` | Maximum `total_uncompressed / compressed_size` ratio. |

All three must be positive numbers; invalid values exit 2. Limits are inclusive: exactly
the limit is allowed, strictly more triggers a warning. The ratio check is skipped when
either total is zero.

For zip archives the uncompressed total sums central-directory `file_size` values and
`compressed_size` sums member `compress_size` values (not the whole file size). For tar
archives the uncompressed total sums member sizes from headers and the compressed size is
the archive file size, so the ratio is only meaningful for compressed tar files. Entry
sizes come from archive metadata and may be wrong; treat these checks as warnings, not a
guarantee.

## Exit codes and errors

| Situation | Exit | Output |
| --- | --- | --- |
| No findings | 0 | `no findings`, or JSON with empty `findings` |
| At least one error or warning finding | 1 | findings and summary, or JSON |
| Bad arguments, unreadable file, non-archive, corrupt archive | 2 | `archguard: <message>` on stderr, empty stdout, without a traceback |

Exit status 0 means the archive is clean; exit status 1 means any finding (warning or
error) was reported; exit status 2 means the audit could not run. For example:

```sh
archguard audit missing.zip
# archguard: cannot read missing.zip: No such file or directory
archguard audit notes.txt
# archguard: not a zip or tar archive: notes.txt
```

## Security note

`archguard` never extracts archive members, never writes symlinks or hardlinks, and never
runs archive contents. Regular zip entries are not decompressed: only central-directory
metadata is read. The exception is a zip symlink target, which is read through the
compressed stream with a 4096-byte cap so the target can be checked without unpacking the
rest. Archives are opened read-only; auditing a read-only archive works.

The limits are evaluated after archive metadata is read. For compressed tar archives,
reading later headers means decompressing through the stream, and metadata can lie about
sizes; for hostile archives also use an outer process/time limit and filesystem quota. Never
pass extracted paths to a shell.

## Development

```sh
python3 -m unittest discover -s tests -t .   # Python 3.9+
python3 tools/make_demo.py --check
python3 scripts/check_readme.py
ruff check . && ruff format --check .    # ruff 0.17.7
```

Demo archives under `examples/` are synthetic and generated deterministically by
`tools/make_demo.py` (fixed timestamps, stored zip format): `unsafe.zip` (8 entries,
3 errors and 4 warnings), `unsafe.tar` (8 entries, 4 errors and 3 warnings), `clean.zip`
(3 entries, no findings) and `budget.zip` (3 stored 80-byte files, clean by default, used
to demonstrate custom limits). `scripts/check_readme.py` verifies the documented console
output against the real CLI.

## Limitations

- Encrypted zip entries and entries with unknown compression methods are reported but not
  decrypted or decompressed; unreadable symlink targets become `unsupported-entry` warnings.
- Symlink escapes are checked lexically against the member's parent directory without
  consulting the filesystem; chains of symlinks are not followed.
- Plain tar archives have a compressed size larger than their uncompressed total, so ratio
  checks matter mostly for compressed tar files; zip ratio uses summed member sizes.
- Entry count, size and ratio checks are warning-level findings evaluated after archive
  metadata is read; scanning does not stop early.
- Timestamps, owners and checksums are not reported; the auditor inspects names, modes,
  link targets, sizes, methods, flags and types needed for the findings above.
- Only zip and tar archives are supported; other formats such as 7z, rar or cpio are
  rejected as not a zip or tar archive.

## License

MIT. See [LICENSE](LICENSE).
