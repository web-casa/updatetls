#!/usr/bin/env bash
# End-to-end real-distro test suite executed on ovh-pve across CT 251-255.
# Requires: CT 251-255 running and /tmp/updatetls-v2.0.1-rc1 uploaded on ovh-pve.
set -euo pipefail

BIN_SRC="/tmp/updatetls-v2.0.1-rc1"
OUT_HOST="/tmp/ut-ovh-results"
rm -rf "$OUT_HOST"
mkdir -p "$OUT_HOST"

if [ ! -x "$BIN_SRC" ]; then
  chmod +x "$BIN_SRC"
fi

echo "=== Pushing static updatetls binary into CT 251-255 ==="
for ctid in 251 252 253 254 255; do
  sudo /usr/sbin/pct push "$ctid" "$BIN_SRC" /usr/bin/updatetls --perms 0755
  sudo /usr/sbin/pct exec "$ctid" -- /usr/bin/updatetls version
done

# ------------------------------------------------------------------------------
# CT 251: Debian 12 (OpenSSL 3.0 + OpenSSH 9.2 + PostgreSQL 15 + Official v2.0.0 check)
# ------------------------------------------------------------------------------
echo ""
echo "================ [CT 251: Debian 12] ================"
sudo /usr/sbin/pct exec 251 -- bash -euo pipefail -c '
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq openssh-server postgresql openssl python3 curl ca-certificates >/dev/null
systemctl enable --now ssh postgresql

echo "[INVENTORY] uname=$(uname -r) | $(openssl version) | $(ssh -V 2>&1)"

# T1: Official GitHub Release v2.0.0 supply-chain + SHA256SUMS verification
mkdir -p /tmp/t1-rel && cd /tmp/t1-rel
curl -fsSLO https://github.com/web-casa/updatetls/releases/download/v2.0.0/updatetls_v2.0.0_linux_amd64.tar.gz
curl -fsSLO https://github.com/web-casa/updatetls/releases/download/v2.0.0/SHA256SUMS
grep "updatetls_v2.0.0_linux_amd64.tar.gz" SHA256SUMS | sha256sum -c -
tar -xzf updatetls_v2.0.0_linux_amd64.tar.gz updatetls
./updatetls version
if ldd ./updatetls 2>&1 | grep -qiE "libc\.so|libssl|libcrypto"; then
  echo "FAIL: official release binary has dynamic libs!" >&2; exit 1
fi
echo "PASS [T1]: Official v2.0.0 release downloaded, SHA256 verified, static binary confirmed"

# T3 + T4a: Debian 12 OpenSSH 9.2 + PostgreSQL 15 (SSL ON)
PG_CONF="$(su - postgres -c "psql -tAc \"SHOW config_file;\"" | tr -d "[:space:]")"
echo "[PG15] config_file=$PG_CONF ssl=$(su - postgres -c "psql -tAc \"SHOW ssl;\"")"
sed -i "s/^#*ssl =.*/ssl = on/" "$PG_CONF"
systemctl reload postgresql && sleep 1

rm -rf /tmp/ut-deb12-sslon
updatetls probe \
  --target "ssh://127.0.0.1:22" \
  --target "postgres://127.0.0.1:5432?mode=sslrequest" \
  --out /tmp/ut-deb12-sslon

python3 - <<PY
import json
d = json.load(open("/tmp/ut-deb12-sslon/report.json"))
by_id = {f["id"]: f for f in d["findings"]}
assert by_id["openssl-cli"]["evidenceState"] == "classical_only", by_id["openssl-cli"]
ssh_f = [f for f in d["findings"] if f["id"].startswith("live-ssh-")][0]
assert ssh_f["evidenceKind"] == "advertised", ssh_f
assert ssh_f["evidenceState"] == "capable" and "sntrup761x25519-sha512" in ssh_f["algorithmsFound"], ssh_f
pg_f = [f for f in d["findings"] if f["id"].startswith("live-pg-")][0]
assert pg_f["evidenceKind"] == "negotiated" and pg_f["evidenceState"] == "classical_only", pg_f
print("PASS [CT251 SSL=ON]: OpenSSL3.0 classical, SSH9.2 sntrup761 advertised, PG15 classical negotiated")
PY

# T4b: PostgreSQL 15 SSL OFF -> SSLRequest Declined ("N")
sed -i "s/^ssl = on/ssl = off/" "$PG_CONF"
systemctl restart postgresql
rm -rf /tmp/ut-deb12-ssloff
updatetls probe --target "postgres://127.0.0.1:5432?mode=sslrequest" --out /tmp/ut-deb12-ssloff
python3 - <<PY
import json
d = json.load(open("/tmp/ut-deb12-ssloff/report.json"))
pg_f = [f for f in d["findings"] if f["id"].startswith("live-pg-")][0]
assert pg_f["evidenceLabel"] == "SSLRequest Declined (" + chr(39) + "N" + chr(39) + " on This Endpoint)", pg_f
assert pg_f["certVerifyStatus"] == "not_attempted", pg_f
cfg_pg = [f for f in d["findings"] if f["id"] == "config-postgres"][0]
assert cfg_pg["evidenceState"] == "classical_only", cfg_pg
print("PASS [CT251 SSL=OFF]: PG15 SSLRequest Declined (N) + config-postgres SSL Off verified")
PY
'
sudo /usr/sbin/pct pull 251 /tmp/ut-deb12-sslon/cbom.cyclonedx.json "$OUT_HOST/cbom-251-deb12.json"

# ------------------------------------------------------------------------------
# CT 252: Debian 13 (OpenSSL 3.5 + Nginx Trap/Fix/Diff + OpenSSH 10 + PG 17 + Deleted Lib + Redaction)
# ------------------------------------------------------------------------------
echo ""
echo "================ [CT 252: Debian 13] ================"
sudo /usr/sbin/pct exec 252 -- bash -euo pipefail -c '
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq nginx openssh-server postgresql openssl python3 ca-certificates >/dev/null
systemctl enable --now ssh postgresql nginx

echo "[INVENTORY] uname=$(uname -r) | $(openssl version) | $(ssh -V 2>&1) | $(nginx -v 2>&1)"
ip -6 addr show lo | grep -q "::1" && echo "[OK] ::1 loopback active"

# Generate self-signed test cert with SANs
mkdir -p /etc/nginx/ut-ssl
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout /etc/nginx/ut-ssl/key.pem -out /etc/nginx/ut-ssl/cert.pem -days 7 \
  -subj "/CN=deb13.test" -addext "subjectAltName=DNS:deb13.test,IP:127.0.0.1,IP:10.20.0.52" 2>/dev/null

# Disable default site and configure explicit IPv4 loopback + IPv6 loopback + private vmbr1 listener
rm -f /etc/nginx/sites-enabled/default
cat >/etc/nginx/conf.d/ut-tls.conf <<NGX
server {
    listen 127.0.0.1:443 ssl;
    listen [::1]:443 ssl;
    listen 10.20.0.52:443 ssl;
    server_name deb13.test;
    ssl_certificate /etc/nginx/ut-ssl/cert.pem;
    ssl_certificate_key /etc/nginx/ut-ssl/key.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519:prime256v1;
    location / { return 200 "ok\n"; }
}
NGX
nginx -t && systemctl reload nginx && sleep 1

# T2-Before: Legacy curve lock on OpenSSL 3.5
rm -rf /tmp/ut-before /tmp/ut-after /tmp/ut-strict
updatetls probe \
  --target "https://127.0.0.1:443?sni=deb13.test" \
  --target "https://[::1]:443?sni=deb13.test" \
  --out /tmp/ut-before --redact

# T2b: verify=strict MUST reject self-signed cert as Handshake Failed / Unknown
updatetls probe \
  --target "https://127.0.0.1:443?sni=deb13.test&verify=strict" \
  --out /tmp/ut-strict

python3 - <<PY
import json
d = json.load(open("/tmp/ut-before/report.json"))
by_id = {f["id"]: f for f in d["findings"]}
assert by_id["openssl-cli"]["evidenceState"] == "capable", by_id["openssl-cli"]
assert by_id["config-nginx"]["evidenceState"] == "classical_only" and by_id["config-nginx"]["evidenceLabel"] == "Static Curve Pinning Detected", by_id["config-nginx"]
tls_items = [f for f in d["findings"] if f["id"].startswith("live-tls-")]
assert len(tls_items) == 2
for f in tls_items:
    assert f["evidenceState"] == "classical_only" and f["evidenceKind"] == "negotiated", f
    assert f["certVerifyStatus"] == "unverified", f

ds = json.load(open("/tmp/ut-strict/report.json"))
sf = [f for f in ds["findings"] if f["id"].startswith("live-tls-")][0]
assert sf["evidenceState"] == "unknown" and sf["evidenceLabel"] == "Handshake Failed / Unknown" and sf["certVerifyStatus"] == "not_attempted", sf
print("PASS [T2-Before + verify=strict]: Legacy curve trap caught on IPv4+IPv6; verify=strict rejected self-signed cert")
PY

# T2-After: Fix ssl_ecdh_curve to X25519MLKEM768:X25519:secp384r1 and diff
sed -i "s/ssl_ecdh_curve X25519:prime256v1;/ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;/" /etc/nginx/conf.d/ut-tls.conf
nginx -t && systemctl reload nginx && sleep 1

updatetls probe \
  --target "https://127.0.0.1:443?sni=deb13.test" \
  --target "https://[::1]:443?sni=deb13.test" \
  --out /tmp/ut-after --redact

set +e
DIFF_JSON="$(updatetls diff --json /tmp/ut-before/report.json /tmp/ut-after/report.json)"
RC_DIFF=$?
updatetls diff /tmp/ut-after/report.json /tmp/ut-after/report.json >/dev/null
RC_SAME=$?
set -e
test "$RC_DIFF" -eq 1
test "$RC_SAME" -eq 0

python3 - "$DIFF_JSON" <<PY
import json, sys
diff = json.loads(sys.argv[1])
assert diff["comparable"] is True and len(diff["improved"]) == 3 and len(diff["regressed"]) == 0, diff
imp_ids = {e["id"] for e in diff["improved"]}
assert "config-nginx" in imp_ids, imp_ids
print("PASS [T2-After + Diff]: 3 improvements (config-nginx + IPv4 + IPv6 X25519MLKEM768), 0 regressions, rc=1/0")
PY

# T3: Real OpenSSH 10.x ML-KEM + first-match-wins drift regression (00-test-legacy.conf)
mkdir -p /run/sshd
rm -rf /tmp/ut-ssh-before /tmp/ut-ssh-after
updatetls probe --target "ssh://127.0.0.1:22" --out /tmp/ut-ssh-before
printf "KexAlgorithms curve25519-sha256\n" >/etc/ssh/sshd_config.d/00-test-legacy.conf
sshd -t && systemctl restart ssh && sleep 1
echo "[SSH10 DRIFT] $(sshd -T | grep -i "^kexalgorithms")"
updatetls probe --target "ssh://127.0.0.1:22" --out /tmp/ut-ssh-after
rm -f /etc/ssh/sshd_config.d/00-test-legacy.conf
sshd -t && systemctl restart ssh && sleep 1

set +e
SSH_DIFF="$(updatetls diff --json /tmp/ut-ssh-before/report.json /tmp/ut-ssh-after/report.json)"
RC_SSH_DIFF=$?
set -e
test "$RC_SSH_DIFF" -eq 1
python3 - "$SSH_DIFF" <<PY
import json, sys
b = json.load(open("/tmp/ut-ssh-before/report.json"))
sb = [f for f in b["findings"] if f["id"].startswith("live-ssh-")][0]
assert sb["evidenceState"] == "observed_live" and sb["evidenceKind"] == "advertised" and "mlkem768x25519-sha256" in sb["algorithmsFound"], sb
sd = json.loads(sys.argv[1])
assert len(sd["regressed"]) >= 1, sd
print("PASS [T3-Deb13 SSH10]: ML-KEM advertised & 00-test-legacy.conf drift caught as regression")
PY

# T4: Real Debian 13 PostgreSQL 17.12 (OpenSSL 3.5) sslrequest + PG17 direct ALPN + auto
# Empirical truth: PG 17 defaults ssl_ecdh_curve='prime256v1' via OBJ_sn2nid() and locks TLS 1.3 to P-256 even on OpenSSL 3.5!
PG_CONF="$(su - postgres -c "psql -tAc \"SHOW config_file;\"" | tr -d "[:space:]")"
echo "[PG17] config_file=$PG_CONF ssl=$(su - postgres -c "psql -tAc \"SHOW ssl;\"") curve=$(su - postgres -c "psql -tAc \"SHOW ssl_ecdh_curve;\"")"
sed -i "s/^#*ssl =.*/ssl = on/" "$PG_CONF"
systemctl reload postgresql && sleep 1
rm -rf /tmp/ut-pg17
updatetls probe \
  --target "postgres://127.0.0.1:5432?mode=sslrequest" \
  --target "postgres://127.0.0.1:5432?mode=direct" \
  --target "postgres://127.0.0.1:5432?mode=auto" \
  --out /tmp/ut-pg17
python3 - <<PY
import json
d = json.load(open("/tmp/ut-pg17/report.json"))
pgs = [f for f in d["findings"] if f["id"].startswith("live-pg-")]
assert len(pgs) == 3
for f in pgs:
    print("  [PG17 " + f["id"] + "] state=" + f["evidenceState"] + " label=" + f["evidenceLabel"] + " detail=" + f["evidenceDetail"])
    assert f["evidenceKind"] == "negotiated", f
# Confirm PG 17 Direct TLS ALPN "postgresql" worked end-to-end AND caught PG 17 prime256v1 lock on OpenSSL 3.5!
assert "mode=direct_alpn" in pgs[1]["evidenceDetail"] and "alpn=postgresql" in pgs[1]["evidenceDetail"], pgs[1]
assert pgs[0]["evidenceState"] == "classical_only" and "secp256r1" in pgs[0]["evidenceLabel"], pgs[0]
print("PASS [T4-Deb13 PG17]: Confirmed PG 17 sslrequest + direct_alpn (alpn=postgresql) AND caught real PG 17 prime256v1 lock on OpenSSL 3.5!")
PY

# T5: Real (deleted) libcrypto.so.3 fixture (listening positive + non-listening negative control)
cp /lib/x86_64-linux-gnu/libcrypto.so.3 /tmp/libcrypto.so.3.ut_pos
cp /lib/x86_64-linux-gnu/libcrypto.so.3 /tmp/libcrypto.so.3.ut_neg
python3 - <<PY &
import ctypes, os, socket, time
lib = ctypes.CDLL("/tmp/libcrypto.so.3.ut_pos")
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 19443))
s.listen(5)
os.unlink("/tmp/libcrypto.so.3.ut_pos")
time.sleep(20)
PY
POS_PID=$!
python3 - <<PY &
import ctypes, os, time
lib = ctypes.CDLL("/tmp/libcrypto.so.3.ut_neg")
os.unlink("/tmp/libcrypto.so.3.ut_neg")
time.sleep(20)
PY
NEG_PID=$!
sleep 1
rm -rf /tmp/ut-deleted
updatetls probe --out /tmp/ut-deleted
kill "$POS_PID" "$NEG_PID" 2>/dev/null || true
wait "$POS_PID" "$NEG_PID" 2>/dev/null || true

python3 - "$POS_PID" "$NEG_PID" <<PY
import json, sys
pos_pid, neg_pid = sys.argv[1], sys.argv[2]
d = json.load(open("/tmp/ut-deleted/report.json"))
del_findings = [f for f in d["findings"] if f["id"].startswith("deleted-lib-")]
assert any(f"deleted-lib-{pos_pid}-" in f["id"] and f["evidenceLabel"] == "Mapped File Deleted on Disk" and f["evidenceState"] == "unknown" and f["evidenceKind"] == "binary_capability" for f in del_findings), del_findings
assert not any(f"deleted-lib-{neg_pid}-" in f["id"] for f in del_findings), del_findings
print(f"PASS [T5-DeletedLib]: Caught listening PID {pos_pid} deleted libcrypto; ignored non-listening PID {neg_pid}")
PY

# T6a: Non-vacuous full redaction check (including Finding.ID P0-1 fix!) + incomparable diff (exit 3)
rm -rf /tmp/ut-unredacted /tmp/ut-redacted
updatetls probe --target "https://10.20.0.52:443?sni=deb13.test" --allow-non-loopback --out /tmp/ut-unredacted
updatetls probe --target "https://10.20.0.52:443?sni=deb13.test" --allow-non-loopback --out /tmp/ut-redacted --redact

python3 - <<PY
raw = open("/tmp/ut-unredacted/report.json").read()
for needle in ["10.20.0.52", "10_20_0_52", "deb13.test", "ut-deb13"]:
    assert needle in raw, f"non-vacuous precondition failed: {needle} missing from unredacted report"
for fn in ["report.json", "cbom.cyclonedx.json", "report.md", "report.html"]:
    red = open(f"/tmp/ut-redacted/{fn}").read()
    for needle in ["10.20.0.52", "10_20_0_52", "deb13.test", "ut-deb13"]:
        assert needle not in red, f"REDACTION LEAK: {needle} found in redacted {fn}!"
print("PASS [T6a-Redaction]: 0 leaks of 10.20.0.52 / 10_20_0_52 / deb13.test / ut-deb13 across all 4 artifacts")
PY

set +e
updatetls diff /tmp/ut-unredacted/report.json /tmp/ut-redacted/report.json >/dev/null
RC_INCOMP=$?
set -e
test "$RC_INCOMP" -eq 3
echo "PASS [T6a-DiffExit3]: Mismatched redactionMode returned exit code 3 (incomparable)"
'
sudo /usr/sbin/pct pull 252 /tmp/ut-after/cbom.cyclonedx.json "$OUT_HOST/cbom-252-deb13.json"

# ------------------------------------------------------------------------------
# CT 253: Rocky Linux 9 (OpenSSL 3.2 + crypto-policies + OpenSSH 8.7)
# ------------------------------------------------------------------------------
echo ""
echo "================ [CT 253: Rocky Linux 9] ================"
sudo /usr/sbin/pct exec 253 -- bash -euo pipefail -c '
dnf -q install -y openssh-server openssl crypto-policies python3 >/dev/null
systemctl enable --now sshd
echo "[INVENTORY] uname=$(uname -r) | $(openssl version) | policy=$(cat /etc/crypto-policies/state/current 2>/dev/null || echo none) | $(ssh -V 2>&1)"
rm -rf /tmp/ut-rocky9
updatetls probe --target "ssh://127.0.0.1:22" --out /tmp/ut-rocky9
python3 - <<PY
import json
d = json.load(open("/tmp/ut-rocky9/report.json"))
by_id = {f["id"]: f for f in d["findings"]}
assert "system-crypto-policy" in by_id and by_id["system-crypto-policy"]["evidenceKind"] == "configured", by_id.keys()
# Live Rocky 9 (late 2026) backported OpenSSL 3.5.x + OpenSSH 9.9p1 while policy=DEFAULT still restricts live sshd!
assert by_id["openssl-cli"]["evidenceState"] in ("capable", "classical_only"), by_id["openssl-cli"]
ssh_f = [f for f in d["findings"] if f["id"].startswith("live-ssh-")][0]
assert ssh_f["evidenceKind"] == "advertised", ssh_f
print("PASS [CT253 Rocky9]: policy=" + by_id["system-crypto-policy"]["version"] + ", OpenSSL=" + by_id["openssl-cli"]["evidenceState"] + " (" + by_id["openssl-cli"]["version"].split()[1] + "), live SSH=" + ssh_f["evidenceLabel"])
PY
'
sudo /usr/sbin/pct pull 253 /tmp/ut-rocky9/cbom.cyclonedx.json "$OUT_HOST/cbom-253-rocky9.json"

# ------------------------------------------------------------------------------
# CT 254: Rocky Linux 10 (OpenSSL 3.5 + crypto-policies + OpenSSH 9.9+ + Cross-CT probe -> CT 252)
# ------------------------------------------------------------------------------
echo ""
echo "================ [CT 254: Rocky Linux 10] ================"
sudo /usr/sbin/pct exec 254 -- bash -euo pipefail -c '
dnf -q install -y openssh-server openssl crypto-policies python3 >/dev/null
systemctl enable --now sshd
echo "[INVENTORY] uname=$(uname -r) | $(openssl version) | policy=$(cat /etc/crypto-policies/state/current 2>/dev/null || echo none) | $(ssh -V 2>&1)"

# T6b: Non-loopback cross-CT target MUST fail with exit 2 without --allow-non-loopback
set +e
updatetls probe --target "https://10.20.0.52:443?sni=deb13.test" --out /tmp/ut-blocked >/dev/null 2>&1
RC_BLK=$?
set -e
test "$RC_BLK" -eq 2
echo "PASS [T6b-LoopbackGuard]: Non-loopback target 10.20.0.52:443 blocked with exit 2"

# With --allow-non-loopback: cross-CT handshake to CT 252 Nginx + local Rocky 10 SSH
rm -rf /tmp/ut-rocky10
updatetls probe \
  --target "ssh://127.0.0.1:22" \
  --target "https://10.20.0.52:443?sni=deb13.test" \
  --allow-non-loopback \
  --out /tmp/ut-rocky10

python3 - <<PY
import json
d = json.load(open("/tmp/ut-rocky10/report.json"))
by_id = {f["id"]: f for f in d["findings"]}
assert "system-crypto-policy" in by_id, by_id.keys()
tls_f = [f for f in d["findings"] if f["id"].startswith("live-tls-")][0]
assert tls_f["evidenceState"] == "observed_live" and "X25519MLKEM768" in tls_f["algorithmsFound"], tls_f
ssh_f = [f for f in d["findings"] if f["id"].startswith("live-ssh-")][0]
print("PASS [CT254 Rocky10]: policy=" + by_id["system-crypto-policy"]["version"] + ", OpenSSL=" + by_id["openssl-cli"]["evidenceState"] + ", SSH=" + ssh_f["evidenceLabel"] + ", Cross-CT TLS=X25519MLKEM768")
PY
'
sudo /usr/sbin/pct pull 254 /tmp/ut-rocky10/cbom.cyclonedx.json "$OUT_HOST/cbom-254-rocky10.json"

# ------------------------------------------------------------------------------
# CT 255: Alpine 3.24 (musl + non-root utuser + --no-exec + overwrite/symlink + link_down=1 offline)
# ------------------------------------------------------------------------------
echo ""
echo "================ [CT 255: Alpine 3.24 (musl)] ================"
sudo /usr/sbin/pct exec 255 -- sh -eu -c '
apk add --no-cache -q openssl python3 >/dev/null
echo "[INVENTORY] uname=$(uname -r) | $(openssl version)"
id utuser >/dev/null 2>&1 || adduser -D utuser

su -s /bin/sh utuser -c "
set -eu
rm -rf /tmp/ut-nonroot /tmp/ut-noexec /tmp/ut-sym
updatetls probe --out /tmp/ut-nonroot
test \"\$(stat -c %a /tmp/ut-nonroot)\" = \"700\"
test \"\$(stat -c %a /tmp/ut-nonroot/report.json)\" = \"600\"

# Overwrite refusal without --overwrite
if updatetls probe --out /tmp/ut-nonroot >/dev/null 2>&1; then
  echo FAIL: overwrote without --overwrite >&2; exit 1
fi

# Symlink destination refusal even WITH --overwrite
mkdir -p /tmp/ut-sym
printf keep-me >/tmp/ut-victim
ln -s /tmp/ut-victim /tmp/ut-sym/report.json
if updatetls probe --out /tmp/ut-sym --overwrite >/dev/null 2>&1; then
  echo FAIL: followed symlink report.json >&2; exit 1
fi
test \"\$(cat /tmp/ut-victim)\" = \"keep-me\"

# --no-exec zero subprocess mode
updatetls probe --no-exec --out /tmp/ut-noexec
"
python3 - <<PY
import json
d = json.load(open("/tmp/ut-noexec/report.json"))
ids = [f["id"] for f in d["findings"]]
assert "openssl-cli" not in ids and any("--no-exec" in w for w in d.get("warnings", [])), d
print("PASS [CT255 NonRoot+NoExec+Symlink+0700/0600]")
PY
'

# T6c: True Air-Gapped Offline Test using Proxmox pct set 255 --net0 ...,link_down=1 with trap restore!
ORIG_NET0="$(sudo /usr/sbin/pct config 255 | awk -F': ' '/^net0:/{print $2}')"
restore_net0() {
  if [ -n "${ORIG_NET0:-}" ]; then
    sudo /usr/sbin/pct set 255 --net0 "$ORIG_NET0" >/dev/null 2>&1 || true
  fi
}
trap restore_net0 EXIT

echo "[T6c] Disconnecting CT 255 net0 via link_down=1..."
sudo /usr/sbin/pct set 255 --net0 "${ORIG_NET0},link_down=1"
sleep 1
sudo /usr/sbin/pct exec 255 -- sh -eu -c '
if ping -c 1 -W 1 10.20.0.1 >/dev/null 2>&1; then
  echo "FAIL: CT 255 still reached gateway while link_down=1!" >&2; exit 1
fi
ping -c 1 -W 1 127.0.0.1 >/dev/null
rm -rf /tmp/ut-airgap
updatetls probe --out /tmp/ut-airgap --redact
updatetls diff /tmp/ut-airgap/report.json /tmp/ut-airgap/report.json
echo "PASS [T6c-AirGap]: Gateway unreachable (link_down=1), loopback ok, offline probe + diff succeeded"
'
restore_net0
trap - EXIT
sleep 1
sudo /usr/sbin/pct exec 255 -- ping -c 1 -W 2 10.20.0.1 >/dev/null && echo "[T6c] CT 255 net0 restored cleanly"
sudo /usr/sbin/pct pull 255 /tmp/ut-airgap/cbom.cyclonedx.json "$OUT_HOST/cbom-255-alpine.json"

echo ""
echo "=== ALL 5 REAL LINUX LXC SUITES PASSED! CBOMs saved to $OUT_HOST ==="
ls -lh "$OUT_HOST"
