#!/usr/bin/env zsh

set -u

SCRIPT_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"
DEFAULT_SIG_DB="$SCRIPT_DIR/signatures.txt"

typeset -gA REASONS

default_exts=(
  exe dll bat cmd scr ps1 js vbs jar com msi apk
)

usage() {
  cat <<USAGE
Usage:
  $(basename "$0") [options] <target_path>

Options:
  --types <list>        Comma-separated scan types: hash,ext,entropy,patterns
  --sig-db <path>       Signature DB file (SHA256 [whitespace] label)
  --entropy-threshold N Shannon entropy threshold (default: 7.2)
  --clamscan            Run ClamAV scan if clamscan is installed
  --json                Print JSON output
  -h, --help            Show this help

Examples:
  $(basename "$0") --types hash,entropy ./downloads
  $(basename "$0") --clamscan --json suspicious.bin
USAGE
}

json_escape() {
  local s="$1"
  s=${s//\\/\\\\}
  s=${s//\"/\\\"}
  s=${s//$'\n'/\\n}
  s=${s//$'\r'/\\r}
  s=${s//$'\t'/\\t}
  print -rn -- "$s"
}

file_entropy() {
  local file="$1"
  python3 - "$file" <<'PY'
import math
import sys

path = sys.argv[1]
try:
    data = open(path, 'rb').read()
except Exception:
    print("0.0")
    sys.exit(0)

if not data:
    print("0.0")
    sys.exit(0)

freq = [0] * 256
for b in data:
    freq[b] += 1

length = len(data)
entropy = 0.0
for c in freq:
    if c:
        p = c / length
        entropy -= p * math.log2(p)

print(f"{entropy:.4f}")
PY
}

load_signatures() {
  local sig_file="$1"
  typeset -gA SIGNATURES

  [[ -f "$sig_file" ]] || return 0

  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" ]] && continue
    [[ "$line" == '#'* ]] && continue

    local hash label
    hash=${line%%[[:space:]]*}
    label=${line#"$hash"}
    label=${label##[[:space:]]#}

    if [[ -n "$hash" && -n "$label" ]]; then
      SIGNATURES["${hash:l}"]="$label"
    fi
  done < "$sig_file"
}

add_reason() {
  local file="$1"
  local reason="$2"

  if [[ -n "${REASONS[$file]-}" ]]; then
    REASONS[$file]="${REASONS[$file]}; $reason"
  else
    REASONS[$file]="$reason"
  fi
}

scan_hash() {
  local file="$1"
  (( ${#SIGNATURES[@]} == 0 )) && return 0

  local hash
  hash=$(sha256sum "$file" 2>/dev/null | awk '{print tolower($1)}') || return 0

  if [[ -n "${SIGNATURES[$hash]-}" ]]; then
    add_reason "$file" "hash match: ${SIGNATURES[$hash]}"
  fi
}

scan_extensions() {
  local file="$1"
  local name ext
  name="${file:t}"
  ext="${name##*.}"
  [[ "$name" == "$ext" ]] && return 0

  ext="${ext:l}"
  for suspicious in "${default_exts[@]}"; do
    if [[ "$ext" == "$suspicious" ]]; then
      add_reason "$file" "suspicious extension: .$ext"
      return 0
    fi
  done
}

scan_entropy() {
  local file="$1"
  local threshold="$2"
  local ent
  ent=$(file_entropy "$file") || ent="0.0"

  awk -v e="$ent" -v t="$threshold" 'BEGIN { exit !(e >= t) }'
  if [[ $? -eq 0 ]]; then
    add_reason "$file" "high entropy: $ent"
  fi
}

scan_patterns() {
  local file="$1"
  local hits=()

  LC_ALL=C grep -aE -m 1 '(powershell -enc|cmd\.exe /c|base64_decode\(|eval\(|/bin/sh)' "$file" >/dev/null 2>&1 && hits+=("suspicious command/payload string")
  LC_ALL=C grep -aE -m 1 '(http://[0-9]{1,3}(\.[0-9]{1,3}){3}|https?://[^[:space:]]+\.(ru|cn|tk|top))' "$file" >/dev/null 2>&1 && hits+=("network IOC-like URL")
  LC_ALL=C grep -aE -m 1 '(MZ.{40,}This program cannot be run in DOS mode)' "$file" >/dev/null 2>&1 && hits+=("embedded PE signature in non-PE context")

  if (( ${#hits[@]} )); then
    add_reason "$file" "${(j:, :)hits}"
  fi
}

run_clamscan() {
  local target="$1"
  local output

  if ! command -v clamscan >/dev/null 2>&1; then
    print "[warn] clamscan requested but not installed" >&2
    return 0
  fi

  output=$(clamscan -ri --no-summary "$target" 2>/dev/null)
  if [[ -n "$output" ]]; then
    while IFS= read -r line; do
      [[ "$line" == *": "*" ]] || continue
      [[ "$line" == *" OK" ]] && continue

      local file threat
      file="${line%%:*}"
      threat="${line#*: }"
      threat="${threat% FOUND}"
      add_reason "$file" "clamscan match: $threat"
    done <<< "$output"
  fi
}

main() {
  local types="hash,ext,entropy,patterns"
  local sig_db="$DEFAULT_SIG_DB"
  local entropy_threshold="7.2"
  local use_clam=0
  local json=0

  local -a args=()

  while (( $# > 0 )); do
    case "$1" in
      --types)
        types="$2"
        shift 2
        ;;
      --sig-db)
        sig_db="$2"
        shift 2
        ;;
      --entropy-threshold)
        entropy_threshold="$2"
        shift 2
        ;;
      --clamscan)
        use_clam=1
        shift
        ;;
      --json)
        json=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        args+=("$1")
        shift
        ;;
    esac
  done

  if (( ${#args[@]} != 1 )); then
    usage >&2
    exit 1
  fi

  local target="${args[1]}"
  if [[ ! -e "$target" ]]; then
    print "error: target '$target' does not exist" >&2
    exit 1
  fi

  load_signatures "$sig_db"

  local -a enabled
  enabled=(${(s:,:)types})

  local -a files
  if [[ -f "$target" ]]; then
    files=("$target")
  else
    while IFS= read -r f; do
      files+=("$f")
    done < <(find "$target" -type f 2>/dev/null)
  fi

  local file t
  for file in "${files[@]}"; do
    for t in "${enabled[@]}"; do
      case "${t:l}" in
        hash) scan_hash "$file" ;;
        ext) scan_extensions "$file" ;;
        entropy) scan_entropy "$file" "$entropy_threshold" ;;
        patterns) scan_patterns "$file" ;;
      esac
    done
  done

  (( use_clam == 1 )) && run_clamscan "$target"

  if (( json == 1 )); then
    print '{'
    print '  "alerts": ['

    local first=1
    for file in ${(k)REASONS}; do
      (( first == 0 )) && print ','
      first=0
      print -rn "    {\"file\": \"$(json_escape "$file")\", \"reason\": \"$(json_escape "${REASONS[$file]}")\"}"
    done

    print ''
    print '  ],'
    print "  \"alert_count\": ${#REASONS[@]}"
    print '}'
  else
    if (( ${#REASONS[@]} == 0 )); then
      print "No suspicious files found."
    else
      print "Suspicious files found: ${#REASONS[@]}"
      print '---'
      for file in ${(ok)REASONS}; do
        print "$file"
        print "  -> ${REASONS[$file]}"
      done
    fi
  fi
}

main "$@"
