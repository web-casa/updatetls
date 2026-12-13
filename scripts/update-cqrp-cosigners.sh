#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
URL="https://www.gstatic.com/mtcs/cosigners/v1/cosigners.json"
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT
curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 60 "$URL" -o "$TMP"
python3 - "$TMP" "$ROOT/data/cqrp-cosigners.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], "r", encoding="utf-8"))
assert "version" in data and "operators" in data and "issuers" in data, "unexpected CQRP cosigners schema"
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2, ensure_ascii=False)
    f.write("\n")
print(f"Updated data/cqrp-cosigners.json -> v{data['version']} ({len(data['operators'])} operators, {len(data['issuers'])} issuers)")
PY
