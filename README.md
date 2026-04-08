# Malscan (zsh)

`malscan.zsh` is a lightweight malware triage scanner written in zsh with multiple scan types.

## Scan types

- `hash`: SHA-256 matching against a local signature database.
- `ext`: suspicious extension checks (`.exe`, `.dll`, `.js`, etc.).
- `entropy`: high-entropy detection (packed/encrypted payload heuristic).
- `patterns`: suspicious strings and simple IOC-like content checks.
- Optional `--clamscan`: delegates to ClamAV if installed.

## Usage

```bash
./malscan.zsh [options] <target_path>
```

Options:

- `--types hash,ext,entropy,patterns`
- `--sig-db ./signatures.txt`
- `--entropy-threshold 7.2`
- `--clamscan`
- `--json`

## Examples

```bash
# scan an entire folder using all built-in types
./malscan.zsh ./samples

# use selected scan types only
./malscan.zsh --types hash,patterns ./downloads

# machine-readable output
./malscan.zsh --json ./samples
```

## Signature DB format

Each non-comment line in `signatures.txt` must be:

```text
<sha256><whitespace><label>
```
