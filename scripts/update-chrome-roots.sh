#!/usr/bin/env bash
# Refresh the embedded Chrome Root Store trust_anchors PEM snapshot AND constraints metadata
# strictly from Chromium root_store.textproto + root_store.certs (never promoting additional_certs).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/engine/pkg/probe/chromeroots"
OUT_PEM="${OUT_DIR}/chrome_root_store.pem"
OUT_JSON="${OUT_DIR}/constraints.json"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Fetching official Chrome Root Store certs & textproto from Chromium..."
curl -fsSL "https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.certs?format=TEXT" \
  | base64 -d > "${TMP_DIR}/all.pem"
curl -fsSL "https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.textproto?format=TEXT" \
  | base64 -d > "${TMP_DIR}/root_store.textproto"

python3 - "${TMP_DIR}/all.pem" "${TMP_DIR}/root_store.textproto" "${OUT_PEM}" "${OUT_JSON}" <<'PY'
import base64, hashlib, json, re, sys
from datetime import datetime, timezone

all_pem_path, tp_path, out_pem_path, out_json_path = sys.argv[1:5]
pem_txt = open(all_pem_path, "r", encoding="utf-8").read()
tp_txt = open(tp_path, "r", encoding="utf-8").read()

ver_m = re.search(r'^version_major:\s*(\d+)', tp_txt, re.M)
ver_major = int(ver_m.group(1)) if ver_m else 0

pem_blocks = re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', pem_txt, re.S)
pem_by_sha = {}
for blk in pem_blocks:
    b64 = "".join(line.strip() for line in blk.splitlines() if not line.startswith("-----"))
    sha = hashlib.sha256(base64.b64decode(b64)).hexdigest().lower()
    pem_by_sha[sha] = blk.strip()

# Parse ONLY trust_anchors { ... } blocks (never additional_certs)
selected_pems = []
constraints_map = {}
i = 0
while True:
    m = re.search(r'^trust_anchors\s*\{', tp_txt[i:], re.M)
    if not m:
        break
    start = i + m.end()
    depth = 1
    j = start
    while j < len(tp_txt) and depth > 0:
        if tp_txt[j] == '{':
            depth += 1
        elif tp_txt[j] == '}':
            depth -= 1
        j += 1
    body = tp_txt[start:j-1]
    sha_m = re.search(r'sha256_hex:\s*"([0-9a-fA-F]+)"', body)
    if sha_m:
        sha = sha_m.group(1).lower()
        if sha not in pem_by_sha:
            raise SystemExit(f"ERROR: trust_anchor {sha} missing from root_store.certs!")
        selected_pems.append(pem_by_sha[sha])
        has_constraints = "constraints" in body or "enforce_anchor_constraints" in body or "permitted_dns_names" in body
        if has_constraints:
            sct_not_after = [int(x) for x in re.findall(r'sct_not_after_sec:\s*(\d+)', body)]
            sct_all_after = [int(x) for x in re.findall(r'sct_all_after_sec:\s*(\d+)', body)]
            constraints_map[sha] = {
                "hasConstraints": True,
                "maxSctNotAfterSec": max(sct_not_after) if sct_not_after else 0,
                "sctNotAfterSec": sct_not_after,
                "sctAllAfterSec": sct_all_after,
            }
    i = j

if len(selected_pems) < 50:
    raise SystemExit(f"ERROR: unexpectedly low trust_anchor count ({len(selected_pems)})")

with open(out_pem_path, "w", encoding="utf-8") as f:
    f.write("\n".join(selected_pems) + "\n")

meta = {
    "versionMajor": ver_major,
    "snapshotDate": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
    "trustAnchorCount": len(selected_pems),
    "constrainedAnchorCount": len(constraints_map),
    "constraints": constraints_map,
}
with open(out_json_path, "w", encoding="utf-8") as f:
    json.dump(meta, f, indent=2, sort_keys=True)
    f.write("\n")

print(f"Updated {out_pem_path} & {out_json_path}: version_major={ver_major}, trust_anchors={len(selected_pems)}, constrained={len(constraints_map)}")
PY
