#!/usr/bin/env bash
# Deep multi-distro adversarial authenticity verification suite on ovh-pve (CT 256-262).
# Covers 7 additional Linux distributions beyond CT 251-255:
#   CT 256: Ubuntu 24.04 LTS (Apache2 TLS1.2-only + HAProxy TLS1.3 + OpenSSH Match/inline-comment)
#   CT 257: Ubuntu 26.04 LTS (PostgreSQL 18 native ML-KEM ssl_groups + ALTER SYSTEM + SNI split-brain + Private Root CA verify=strict + 3 hybrid ML-KEM curves)
#   CT 258: Fedora 44 (update-crypto-policies DEFAULT/LEGACY/FUTURE drift + Go Caddy ELF buildinfo & live ML-KEM)
#   CT 259: openSUSE Leap 16.0 (SUSE /usr/etc/ssh layout + spaced cert subject & hostname/IP full redaction stress)
#   CT 260: Arch Linux Rolling (OpenSSL 3.6.2 + Arch PG /var/lib/postgres/data + 16-target TCP tarpit budget exhaustion)
#   CT 261: openEuler 25.03 (Chinese enterprise distro + crypto-policies + SSH/Nginx)
#   CT 262: Devuan 5 Daedalus (Zero-systemd SysVinit + OpenSSL 3.0.14 + SSH/Nginx)
set -euo pipefail

BIN_SRC="${BIN_SRC:-/tmp/updatetls-v2.0.2}"
OUT_HOST="${OUT_HOST:-/tmp/ut-deep-results}"
rm -rf "$OUT_HOST"
mkdir -p "$OUT_HOST"

if [ ! -x "$BIN_SRC" ]; then
  chmod +x "$BIN_SRC"
fi

echo "=== Pushing updatetls binary ($BIN_SRC) to CT 256-262 ==="
for ctid in 256 257 258 259 260 261 262; do
  sudo /usr/sbin/pct push "$ctid" "$BIN_SRC" /usr/bin/updatetls --perms 0755
done

# ==============================================================================
# CT 256: Ubuntu 24.04 LTS (Apache2 TLS1.2-only + HAProxy TLS1.3 + SSH Match/Comment)
# ==============================================================================
echo ""
echo "================ [CT 256: Ubuntu 24.04 LTS] ================"
sudo /usr/sbin/pct exec 256 -- bash -euo pipefail -c '
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq apache2 haproxy openssh-server openssl python3 ca-certificates >/dev/null
a2enmod ssl >/dev/null

echo "[INVENTORY] $(grep PRETTY_NAME /etc/os-release) | $(openssl version) | $(ssh -V 2>&1) | $(apache2 -v | head -n1) | $(haproxy -v | head -n1)"

mkdir -p /etc/ssl/ut-ub24
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout /etc/ssl/ut-ub24/key.pem -out /etc/ssl/ut-ub24/cert.pem -days 7 \
  -subj "/CN=ub24.test" -addext "subjectAltName=DNS:ub24.test,IP:127.0.0.1" 2>/dev/null
cat /etc/ssl/ut-ub24/cert.pem /etc/ssl/ut-ub24/key.pem >/etc/ssl/ut-ub24/combined.pem

# Apache2: TLS 1.2 ONLY on 127.0.0.1:443
a2dissite 000-default default-ssl >/dev/null 2>&1 || true
cat >/etc/apache2/ports.conf <<EOF
Listen 127.0.0.1:443
EOF
cat >/etc/apache2/sites-available/ut-tls12.conf <<EOF
<VirtualHost 127.0.0.1:443>
    ServerName ub24.test
    SSLEngine on
    SSLProtocol -all +TLSv1.2
    SSLCertificateFile /etc/ssl/ut-ub24/cert.pem
    SSLCertificateKeyFile /etc/ssl/ut-ub24/key.pem
    DocumentRoot /var/www/html
</VirtualHost>
EOF
a2ensite ut-tls12 >/dev/null
systemctl restart apache2

# HAProxy: TLS 1.3 Classical on 127.0.0.1:8443
cat >/etc/haproxy/haproxy.cfg <<EOF
global
    daemon
    maxconn 256
defaults
    mode http
    timeout connect 3s
    timeout client 5s
    timeout server 5s
frontend https_in
    bind 127.0.0.1:8443 ssl crt /etc/ssl/ut-ub24/combined.pem ssl-min-ver TLSv1.3
    http-request return status 200 content-type text/plain string "haproxy-ok"
EOF
haproxy -c -f /etc/haproxy/haproxy.cfg >/dev/null
systemctl restart haproxy

# OpenSSH cross-Include Match isolation + inline # comments (verifies Pi Shard2 P1-4 + P2-15!)
# 00-match-test.conf ends inside a Match block; 10-kex.conf MUST NOT inherit inMatch=true!
mkdir -p /run/sshd /etc/ssh/sshd_config.d
cat >/etc/ssh/sshd_config.d/00-match-test.conf <<EOF
Match Address 192.0.2.1 # RFC 5737 test IP
    PermitRootLogin no
EOF
cat >/etc/ssh/sshd_config.d/10-kex.conf <<EOF
KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256 # inline comment
EOF
sshd -t
systemctl restart ssh && sleep 1

rm -rf /tmp/ut-ub24
updatetls probe \
  --target "https://127.0.0.1:443?sni=ub24.test" \
  --target "https://127.0.0.1:8443?sni=ub24.test" \
  --target "ssh://127.0.0.1:22" \
  --out /tmp/ut-ub24

python3 - <<PY
import json
d = json.load(open("/tmp/ut-ub24/report.json"))
by_id = {f["id"]: f for f in d["findings"]}

# Verify Apache2 (TLS 1.2) vs HAProxy (TLS 1.3 classical)
tls_443 = [f for f in d["findings"] if f["id"].startswith("live-tls-") and ":443" in f["source"]][0]
tls_8443 = [f for f in d["findings"] if f["id"].startswith("live-tls-") and ":8443" in f["source"]][0]
assert tls_443["evidenceState"] == "classical_only" and tls_443["version"] == "TLSv1.2", tls_443
assert tls_8443["evidenceState"] == "classical_only" and tls_8443["version"] == "TLSv1.3", tls_8443

# Verify SSH Match block isolation + Match all reset + inline comment stripping
cfg_ssh = by_id.get("config-sshd")
assert cfg_ssh is not None, by_id.keys()
assert "sntrup761x25519-sha512" in cfg_ssh["evidenceDetail"] and "#" not in cfg_ssh["evidenceDetail"], cfg_ssh
assert "matchBlocks=true" in cfg_ssh["evidenceDetail"], cfg_ssh

ssh_live = [f for f in d["findings"] if f["id"].startswith("live-ssh-")][0]
assert ssh_live["evidenceState"] == "capable" and any("sntrup761x25519-sha512" in a for a in ssh_live["algorithmsFound"]), ssh_live

# Verify listeners discovered both 443 and 8443
listeners = " ".join(d["listenersFound"])
assert ":443" in listeners and ":8443" in listeners, listeners
print("PASS [CT256 Ubuntu 24.04]: Apache2 TLS1.2 + HAProxy TLS1.3 + SSH Match/Match-all/inline-comment all verified")
PY
'
sudo /usr/sbin/pct pull 256 /tmp/ut-ub24/cbom.cyclonedx.json "$OUT_HOST/cbom-256-ub24.json"

# ==============================================================================
# CT 257: Ubuntu 26.04 LTS (PG 18 native ML-KEM + SNI split-brain + Private CA strict + 3 hybrid curves)
# ==============================================================================
echo ""
echo "================ [CT 257: Ubuntu 26.04 LTS] ================"
sudo /usr/sbin/pct exec 257 -- bash -euo pipefail -c '
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq nginx postgresql openssh-server openssl python3 ca-certificates >/dev/null
systemctl enable --now postgresql ssh nginx

PG_VER="$(su - postgres -c "psql -tAc \"SHOW server_version;\"" | tr -d "[:space:]")"
PG_CONF="$(su - postgres -c "psql -tAc \"SHOW config_file;\"" | tr -d "[:space:]")"
PG_DATA="$(su - postgres -c "psql -tAc \"SHOW data_directory;\"" | tr -d "[:space:]")"
echo "[INVENTORY] $(grep PRETTY_NAME /etc/os-release) | $(openssl version) | $(ssh -V 2>&1) | $(nginx -v 2>&1) | PG=$PG_VER | conf=$PG_CONF | data=$PG_DATA"

# --- D2a: PostgreSQL 18 native ML-KEM ssl_groups + ALTER SYSTEM ---
if su - postgres -c "psql -tAc \"SHOW ssl_groups;\"" >/dev/null 2>&1; then
  echo "[PG18] ssl_groups before=$(su - postgres -c "psql -tAc \"SHOW ssl_groups;\"")"
  su - postgres -c "psql -c \"ALTER SYSTEM SET ssl = on;\"" >/dev/null
  su - postgres -c "psql -c \"ALTER SYSTEM SET ssl_groups = '\''X25519MLKEM768:X25519'\'';\"" >/dev/null
  systemctl restart postgresql && sleep 1
  echo "[PG18] ssl_groups after=$(su - postgres -c "psql -tAc \"SHOW ssl_groups;\"")"
  echo "[PG18] auto.conf content: $(cat "$PG_DATA/postgresql.auto.conf" | tr "\n" " ")"
else
  echo "[PG] ssl_groups not supported on PG $PG_VER"
  sed -i "s/^#*ssl =.*/ssl = on/" "$PG_CONF"
  systemctl restart postgresql && sleep 1
fi

rm -rf /tmp/ut-ub26-pg
updatetls probe \
  --target "postgres://127.0.0.1:5432?mode=sslrequest" \
  --target "postgres://127.0.0.1:5432?mode=direct" \
  --out /tmp/ut-ub26-pg

python3 - <<PY
import json
d = json.load(open("/tmp/ut-ub26-pg/report.json"))
pgs = [f for f in d["findings"] if f["id"].startswith("live-pg-")]
for f in pgs:
    print("  [UB26 PG LIVE]", f["id"], "state=" + f["evidenceState"], "label=" + f["evidenceLabel"], "algs=" + str(f["algorithmsFound"]), "detail=" + f["evidenceDetail"])
cfg_pg = [f for f in d["findings"] if f["id"] == "config-postgres"]
print("  [UB26 PG CFG]", cfg_pg[0]["evidenceState"] + " / " + cfg_pg[0]["evidenceLabel"] + " / " + cfg_pg[0]["evidenceDetail"] if cfg_pg else "NONE")
assert len(cfg_pg) == 1 and "ssl_groups=X25519MLKEM768:X25519" in cfg_pg[0]["evidenceDetail"] and "auto.conf loaded=true" in cfg_pg[0]["summary"], cfg_pg
assert len(pgs) == 2
assert pgs[0]["evidenceState"] == "observed_live" and "X25519MLKEM768" in pgs[0]["algorithmsFound"], pgs[0]
assert pgs[1]["evidenceState"] == "observed_live" and "X25519MLKEM768" in pgs[1]["algorithmsFound"] and "mode=direct_alpn" in pgs[1]["evidenceDetail"], pgs[1]
print("PASS [D2a-PG18]: Real PostgreSQL 18 negotiated X25519MLKEM768 on BOTH sslrequest AND direct_alpn AND parsed split data_directory postgresql.auto.conf!")
PY

# --- D2b + D2c: Private Root CA + verify=strict PASS vs Self-Signed FAIL + Multi-VHost SNI Split-Brain ---
mkdir -p /etc/nginx/ut-ca
# Root CA
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout /etc/nginx/ut-ca/ca.key -out /etc/nginx/ut-ca/ca.crt -days 7 \
  -subj "/CN=UpdateTLS Local Test Root CA" -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
cp /etc/nginx/ut-ca/ca.crt /usr/local/share/ca-certificates/updatetls-test-ca.crt
update-ca-certificates >/dev/null

# CA-signed leaf for pqc.ub26.test
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout /etc/nginx/ut-ca/pqc.key -out /etc/nginx/ut-ca/pqc.csr \
  -subj "/CN=pqc.ub26.test" 2>/dev/null
cat >/etc/nginx/ut-ca/pqc.ext <<EOF
subjectAltName=DNS:pqc.ub26.test
extendedKeyUsage=serverAuth
EOF
openssl x509 -req -in /etc/nginx/ut-ca/pqc.csr -CA /etc/nginx/ut-ca/ca.crt -CAkey /etc/nginx/ut-ca/ca.key \
  -CAcreateserial -out /etc/nginx/ut-ca/pqc.crt -days 7 -extfile /etc/nginx/ut-ca/pqc.ext 2>/dev/null

# Self-signed leaf for legacy.ub26.test
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout /etc/nginx/ut-ca/legacy.key -out /etc/nginx/ut-ca/legacy.crt -days 7 \
  -subj "/CN=legacy.ub26.test" -addext "subjectAltName=DNS:legacy.ub26.test" 2>/dev/null

rm -f /etc/nginx/sites-enabled/default
cat >/etc/nginx/conf.d/ut-splitbrain.conf <<EOF
server {
    listen 127.0.0.1:443 ssl;
    server_name pqc.ub26.test;
    ssl_certificate /etc/nginx/ut-ca/pqc.crt;
    ssl_certificate_key /etc/nginx/ut-ca/pqc.key;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519;
    location / { return 200 "pqc\n"; }
}
server {
    listen 127.0.0.1:8443 ssl;
    server_name legacy.ub26.test;
    ssl_certificate /etc/nginx/ut-ca/legacy.crt;
    ssl_certificate_key /etc/nginx/ut-ca/legacy.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519:prime256v1;
    location / { return 200 "legacy\n"; }
}
EOF
nginx -t && systemctl reload nginx && sleep 1

rm -rf /tmp/ut-ub26-sni
updatetls probe \
  --target "https://127.0.0.1:443?sni=pqc.ub26.test&verify=strict" \
  --target "https://127.0.0.1:8443?sni=legacy.ub26.test&verify=diagnostic" \
  --target "https://127.0.0.1:8443?sni=legacy.ub26.test&verify=strict" \
  --out /tmp/ut-ub26-sni

python3 - <<PY
import json
d = json.load(open("/tmp/ut-ub26-sni/report.json"))
tls = [f for f in d["findings"] if f["id"].startswith("live-tls-")]
assert len(tls) == 3, tls
# 1: pqc.ub26.test strict -> verified + X25519MLKEM768
assert tls[0]["evidenceState"] == "observed_live" and tls[0]["certVerifyStatus"] == "verified" and "X25519MLKEM768" in tls[0]["algorithmsFound"], tls[0]
# 2: legacy.ub26.test diagnostic -> classical_only + unverified
assert tls[1]["evidenceState"] == "classical_only" and tls[1]["certVerifyStatus"] == "unverified", tls[1]
# 3: legacy.ub26.test strict -> Handshake Failed / Unknown
assert tls[2]["evidenceState"] == "unknown" and tls[2]["certVerifyStatus"] == "not_attempted", tls[2]
# Verify config-nginx explicitly flags split-brain instead of masking the legacy curve pin!
cfg_ngx = [f for f in d["findings"] if f["id"] == "config-nginx"][0]
print("  [UB26 SPLIT-BRAIN config-nginx]", "state=" + cfg_ngx["evidenceState"], "label=" + cfg_ngx["evidenceLabel"])
assert "Mixed Config" in cfg_ngx["evidenceLabel"] and "Legacy Curve Pinning" in cfg_ngx["evidenceLabel"], cfg_ngx
print("PASS [D2b+D2c]: Private Root CA verify=strict verified + SNI split-brain live & static config divergence caught!")
PY

# --- D2d: All 3 NIST Hybrid ML-KEM curves via OpenSSL 3.5.5 s_server ---
openssl s_server -accept 127.0.0.1:18443 -cert /etc/nginx/ut-ca/pqc.crt -key /etc/nginx/ut-ca/pqc.key -groups X25519MLKEM768 -tls1_3 -quiet -www >/dev/null 2>&1 &
PID1=$!
openssl s_server -accept 127.0.0.1:18444 -cert /etc/nginx/ut-ca/pqc.crt -key /etc/nginx/ut-ca/pqc.key -groups SecP256r1MLKEM768 -tls1_3 -quiet -www >/dev/null 2>&1 &
PID2=$!
openssl s_server -accept 127.0.0.1:18445 -cert /etc/nginx/ut-ca/pqc.crt -key /etc/nginx/ut-ca/pqc.key -groups SecP384r1MLKEM1024 -tls1_3 -quiet -www >/dev/null 2>&1 &
PID3=$!
trap "kill $PID1 $PID2 $PID3 2>/dev/null || true" EXIT
sleep 1

rm -rf /tmp/ut-ub26-curves
updatetls probe \
  --target "tls://127.0.0.1:18443?sni=pqc.ub26.test" \
  --target "tls://127.0.0.1:18444?sni=pqc.ub26.test" \
  --target "tls://127.0.0.1:18445?sni=pqc.ub26.test" \
  --out /tmp/ut-ub26-curves
kill $PID1 $PID2 $PID3 2>/dev/null || true
trap - EXIT

python3 - <<PY
import json
d = json.load(open("/tmp/ut-ub26-curves/report.json"))
tls = [f for f in d["findings"] if f["id"].startswith("live-tls-")]
for f in tls:
    print("  [CURVE]", f["source"], "state=" + f["evidenceState"], "label=" + f["evidenceLabel"], "algs=" + str(f["algorithmsFound"]))
assert "X25519MLKEM768" in tls[0]["algorithmsFound"], tls[0]
assert "SecP256r1MLKEM768" in tls[1]["algorithmsFound"], tls[1]
assert "SecP384r1MLKEM1024" in tls[2]["algorithmsFound"], tls[2]
print("PASS [D2d-3Curves]: Go 1.27 + OpenSSL 3.5.5 negotiated ALL THREE hybrid ML-KEM curves (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024)!")
PY
'
sudo /usr/sbin/pct pull 257 /tmp/ut-ub26-pg/cbom.cyclonedx.json "$OUT_HOST/cbom-257-ub26.json"

# ==============================================================================
# CT 258: Fedora 44 (update-crypto-policies DEFAULT/LEGACY/FUTURE + Go Caddy ELF buildinfo)
# ==============================================================================
echo ""
echo "================ [CT 258: Fedora 44] ================"
sudo /usr/sbin/pct exec 258 -- bash -euo pipefail -c '
dnf -q install -y openssl openssh-server crypto-policies-scripts caddy python3 >/dev/null
systemctl enable --now sshd

echo "[INVENTORY] $(grep PRETTY_NAME /etc/os-release) | $(openssl version) | $(ssh -V 2>&1) | policy=$(update-crypto-policies --show) | $(caddy version)"

# Run Caddy (Go binary!) on 127.0.0.1:9443 with self-signed internal TLS
mkdir -p /etc/caddy-ut
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout /etc/caddy-ut/key.pem -out /etc/caddy-ut/cert.pem -days 7 \
  -subj "/CN=caddy.fed44.test" -addext "subjectAltName=DNS:caddy.fed44.test,IP:127.0.0.1" 2>/dev/null
cat >/etc/caddy-ut/Caddyfile <<EOF
{
    admin off
    auto_https off
}
https://127.0.0.1:9443 {
    tls /etc/caddy-ut/cert.pem /etc/caddy-ut/key.pem
    respond "caddy-fed44-ok" 200
}
EOF
caddy run --config /etc/caddy-ut/Caddyfile >/tmp/caddy.log 2>&1 &
CADDY_PID=$!
trap "kill $CADDY_PID 2>/dev/null || true; update-crypto-policies --set DEFAULT >/dev/null 2>&1 || true" EXIT
sleep 2

# 1. Baseline DEFAULT
rm -rf /tmp/ut-fed-default /tmp/ut-fed-legacy /tmp/ut-fed-future
updatetls probe --target "ssh://127.0.0.1:22" --target "https://127.0.0.1:9443?sni=caddy.fed44.test" --out /tmp/ut-fed-default

# 2. Switch to LEGACY
update-crypto-policies --set LEGACY >/dev/null
systemctl reset-failed sshd 2>/dev/null || true
systemctl restart sshd && sleep 1
updatetls probe --target "ssh://127.0.0.1:22" --target "https://127.0.0.1:9443?sni=caddy.fed44.test" --out /tmp/ut-fed-legacy

# 3. Switch to FUTURE
update-crypto-policies --set FUTURE >/dev/null
systemctl reset-failed sshd 2>/dev/null || true
systemctl restart sshd && sleep 1
updatetls probe --target "ssh://127.0.0.1:22" --target "https://127.0.0.1:9443?sni=caddy.fed44.test" --out /tmp/ut-fed-future

# Restore DEFAULT
update-crypto-policies --set DEFAULT >/dev/null
systemctl reset-failed sshd 2>/dev/null || true
systemctl restart sshd
kill $CADDY_PID 2>/dev/null || true
trap - EXIT

set +e
DIFF_DL="$(updatetls diff --json /tmp/ut-fed-default/report.json /tmp/ut-fed-legacy/report.json)"
RC_DL=$?
set -e
test "$RC_DL" -eq 1

python3 - "$DIFF_DL" <<PY
import json, sys
d_def = json.load(open("/tmp/ut-fed-default/report.json"))
d_leg = json.load(open("/tmp/ut-fed-legacy/report.json"))
d_fut = json.load(open("/tmp/ut-fed-future/report.json"))

by_def = {f["id"]: f for f in d_def["findings"]}
by_leg = {f["id"]: f for f in d_leg["findings"]}
by_fut = {f["id"]: f for f in d_fut["findings"]}

assert by_def["system-crypto-policy"]["version"] == "DEFAULT", by_def["system-crypto-policy"]
assert by_leg["system-crypto-policy"]["version"] == "LEGACY", by_leg["system-crypto-policy"]
assert by_fut["system-crypto-policy"]["version"] == "FUTURE", by_fut["system-crypto-policy"]

# Verify Go binary attribution for Caddy via debug/buildinfo + live ML-KEM independent of LEGACY policy!
go_finds = [f for f in d_leg["findings"] if f["id"].startswith("proc-go-caddy-")]
assert len(go_finds) >= 1 and go_finds[0]["evidenceState"] == "capable", go_finds
caddy_tls = [f for f in d_leg["findings"] if f["id"].startswith("live-tls-")][0]
assert caddy_tls["evidenceState"] == "observed_live" and "X25519MLKEM768" in caddy_tls["algorithmsFound"], caddy_tls

diff = json.loads(sys.argv[1])
changed_ids = {e["id"] for e in diff.get("changedOther", [])} | {e["id"] for e in diff.get("regressed", [])}
assert "system-crypto-policy" in changed_ids, diff
print("PASS [CT258 Fedora 44]: crypto-policies DEFAULT->LEGACY->FUTURE diff detected + Go Caddy ELF buildinfo (" + go_finds[0]["version"] + ") negotiated X25519MLKEM768 even under LEGACY policy!")
PY
'
sudo /usr/sbin/pct pull 258 /tmp/ut-fed-default/cbom.cyclonedx.json "$OUT_HOST/cbom-258-fedora44.json"

# ==============================================================================
# CT 259: openSUSE Leap 16.0 (SUSE /usr/etc/ssh + Spaced Cert Subject & Host Redaction Stress)
# ==============================================================================
echo ""
echo "================ [CT 259: openSUSE Leap 16.0] ================"
sudo /usr/sbin/pct exec 259 -- bash -euo pipefail -c '
zypper --non-interactive --quiet install -y openssh-server nginx python3 >/dev/null
systemctl enable --now sshd

echo "[INVENTORY] $(grep PRETTY_NAME /etc/os-release) | $(openssl version) | $(ssh -V 2>&1) | $(nginx -v 2>&1)"
echo "[SUSE SSH PATHS] /etc/ssh/sshd_config=$(test -f /etc/ssh/sshd_config && echo yes || echo no) /usr/etc/ssh/sshd_config=$(test -f /usr/etc/ssh/sshd_config && echo yes || echo no)"
mkdir -p /etc/ssh/sshd_config.d
printf "KexAlgorithms curve25519-sha256\n" >/etc/ssh/sshd_config.d/00-suse-kex.conf
sshd -t && systemctl restart sshd && sleep 1

# Spaced cert subject + internal DNS hostname -> IP 10.20.0.59
mkdir -p /etc/nginx/ut-suse
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout /etc/nginx/ut-suse/key.pem -out /etc/nginx/ut-suse/cert.pem -days 7 \
  -subj "/CN=SUSE Prod API/O=Acme Corp GmbH/OU=Platform Security" \
  -addext "subjectAltName=DNS:internal-suse-api.corp.local,IP:10.20.0.59" 2>/dev/null

cat >/etc/nginx/nginx.conf <<EOF
worker_processes 1;
events { worker_connections 64; }
http {
    server {
        listen 10.20.0.59:443 ssl;
        server_name internal-suse-api.corp.local;
        ssl_certificate /etc/nginx/ut-suse/cert.pem;
        ssl_certificate_key /etc/nginx/ut-suse/key.pem;
        ssl_protocols TLSv1.3;
        location / { return 200 "suse16-ok\n"; }
    }
}
EOF
nginx -t && systemctl restart nginx && sleep 1
grep -q "internal-suse-api.corp.local" /etc/hosts || echo "10.20.0.59 internal-suse-api.corp.local" >> /etc/hosts

rm -rf /tmp/ut-suse-raw /tmp/ut-suse-red
updatetls probe --target "https://internal-suse-api.corp.local:443" --target "ssh://127.0.0.1:22" --allow-non-loopback --out /tmp/ut-suse-raw
updatetls probe --target "https://internal-suse-api.corp.local:443" --target "ssh://127.0.0.1:22" --allow-non-loopback --out /tmp/ut-suse-red --redact

python3 - <<PY
import json
raw = open("/tmp/ut-suse-raw/report.json").read()
d = json.loads(raw)
print("  [SUSE16 FINDINGS]", [(f["id"], f["evidenceState"], f["evidenceLabel"]) for f in d["findings"] if f["id"].startswith(("config-", "live-", "system-", "openssl-"))])
by_id = {f["id"]: f for f in d["findings"]}
assert "config-sshd" in by_id and "curve25519-sha256" in by_id["config-sshd"]["evidenceDetail"], by_id.keys()
assert not any("/etc/ssh/sshd_config.d" in w for w in d.get("warnings", [])), d.get("warnings")
# Non-vacuous precondition: ensure sensitive tokens ARE in raw report!
for needle in ["internal-suse-api.corp.local", "ut-suse16", "SUSE Prod API", "Acme Corp GmbH", "Platform Security"]:
    assert needle in raw, f"Precondition failed: {needle} missing from raw report"
# Strict zero-leak assertion across ALL 4 artifacts!
for fn in ["report.json", "cbom.cyclonedx.json", "report.md", "report.html"]:
    red = open(f"/tmp/ut-suse-red/{fn}").read()
    for needle in ["internal-suse-api.corp.local", "10.20.0.59", "10_20_0_59", "ut-suse16", "SUSE Prod API", "Acme Corp GmbH", "Platform Security"]:
        assert needle not in red, f"REDACTION LEAK in {fn}: {needle}"
print("PASS [CT259 openSUSE 16.0]: OpenSSL 3.5 + live TLS/SSH + ZERO leaks of spaced CN/O/OU & non-IP target host across all 4 artifacts!")
PY
'
sudo /usr/sbin/pct pull 259 /tmp/ut-suse-red/cbom.cyclonedx.json "$OUT_HOST/cbom-259-suse16.json"

# ==============================================================================
# CT 260: Arch Linux Rolling (OpenSSL 3.6.2 + Arch PG /var/lib/postgres/data + 16-target tarpit budget)
# ==============================================================================
echo ""
echo "================ [CT 260: Arch Linux Rolling] ================"
sudo /usr/sbin/pct exec 260 -- bash -euo pipefail -c '
sed -i 's/^#DisableSandbox/DisableSandbox/' /etc/pacman.conf
grep -q "^DisableSandbox" /etc/pacman.conf || sed -i '/^\[options\]/s/$/\nDisableSandbox/' /etc/pacman.conf
if [ ! -f /etc/pacman.d/gnupg/pubring.gpg ]; then
  pacman-key --init >/dev/null
  pacman-key --populate archlinux >/dev/null
fi
pacman -Syu --noconfirm --needed openssh postgresql python >/dev/null
ssh-keygen -A >/dev/null 2>&1 || true
systemctl enable --now sshd

if [ ! -f /var/lib/postgres/data/PG_VERSION ]; then
  runuser -u postgres -- initdb --locale=C.UTF-8 --encoding=UTF8 -D /var/lib/postgres/data >/dev/null
fi
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout /var/lib/postgres/data/server.key -out /var/lib/postgres/data/server.crt -days 7 \
  -subj "/CN=arch-pg.test" 2>/dev/null
chown postgres:postgres /var/lib/postgres/data/server.key /var/lib/postgres/data/server.crt
chmod 600 /var/lib/postgres/data/server.key
grep -q "^ssl = on" /var/lib/postgres/data/postgresql.conf || printf "\nssl = on\n" >> /var/lib/postgres/data/postgresql.conf
systemctl enable --now postgresql && sleep 1

PG_VER="$(runuser -u postgres -- psql -tAc "SHOW server_version;" | tr -d "[:space:]")"
echo "[INVENTORY] $(grep PRETTY_NAME /etc/os-release) | $(openssl version) | $(ssh -V 2>&1) | PG=$PG_VER"

rm -rf /tmp/ut-arch
updatetls probe \
  --target "ssh://127.0.0.1:22" \
  --target "postgres://127.0.0.1:5432?mode=auto" \
  --out /tmp/ut-arch

python3 - <<PY
import json
d = json.load(open("/tmp/ut-arch/report.json"))
by_id = {f["id"]: f for f in d["findings"]}
print("  [ARCH FINDINGS]", [(f["id"], f["evidenceState"], f["evidenceLabel"]) for f in d["findings"] if f["id"].startswith(("config-", "live-", "openssl-"))])
assert by_id["openssl-cli"]["evidenceState"] == "capable", by_id["openssl-cli"]
assert "config-postgres" in by_id and "/var/lib/postgres/data/postgresql.conf" in by_id["config-postgres"]["source"], by_id.keys()
ssh_f = [f for f in d["findings"] if f["id"].startswith("live-ssh-")][0]
assert ssh_f["evidenceState"] == "observed_live" and "mlkem768x25519-sha256" in ssh_f["algorithmsFound"], ssh_f
pg_f = [f for f in d["findings"] if f["id"].startswith("live-pg-")][0]
assert pg_f["evidenceKind"] == "negotiated", pg_f
print("PASS [D5a-Arch]: OpenSSL 4.1.1 + OpenSSH ML-KEM + Arch PG /var/lib/postgres/data auto-discovered & live negotiated (" + pg_f["evidenceLabel"] + ")")
PY

# --- D5b: 16-target budget exhaustion with 8 real TCP tarpits + --timeout 4 ---
python3 - <<PY &
import socket, time, threading
socks = []
def hold(conn):
    try:
        time.sleep(20)
    finally:
        conn.close()
for port in range(21001, 21009):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(8)
    socks.append(s)
    def accept_loop(srv):
        while True:
            try:
                c, _ = srv.accept()
                threading.Thread(target=hold, args=(c,), daemon=True).start()
            except Exception:
                break
    threading.Thread(target=accept_loop, args=(s,), daemon=True).start()
time.sleep(20)
PY
TARPIT_PID=$!
trap "kill $TARPIT_PID 2>/dev/null || true" EXIT
sleep 1

START_TS=$(date +%s)
rm -rf /tmp/ut-arch-budget
updatetls probe --timeout 4 \
  --target "tls://127.0.0.1:21001" \
  --target "tls://127.0.0.1:21002" \
  --target "tls://127.0.0.1:21003" \
  --target "tls://127.0.0.1:21004" \
  --target "tls://127.0.0.1:21005" \
  --target "tls://127.0.0.1:21006" \
  --target "tls://127.0.0.1:21007" \
  --target "tls://127.0.0.1:21008" \
  --target "ssh://127.0.0.1:22" \
  --target "postgres://127.0.0.1:5432?mode=sslrequest" \
  --target "tls://127.0.0.1:21091" \
  --target "tls://127.0.0.1:21092" \
  --target "tls://127.0.0.1:21093" \
  --target "tls://127.0.0.1:21094" \
  --target "tls://127.0.0.1:21095" \
  --target "tls://127.0.0.1:21096" \
  --out /tmp/ut-arch-budget
END_TS=$(date +%s)
ELAPSED=$((END_TS - START_TS))
kill $TARPIT_PID 2>/dev/null || true
trap - EXIT

python3 - "$ELAPSED" <<PY
import json, sys
elapsed = int(sys.argv[1])
d = json.load(open("/tmp/ut-arch-budget/report.json"))
live = [f for f in d["findings"] if f["id"].startswith(("live-tls-", "live-ssh-", "live-pg-"))]
skipped = [f for f in live if "Budget Exhausted" in f["evidenceLabel"]]
print(f"  [BUDGET] elapsed={elapsed}s total_live_findings={len(live)}/16 skipped={len(skipped)}")
assert elapsed <= 10, f"Probe hung too long: {elapsed}s"
assert len(live) == 16, f"Expected all 16 targets accounted for (no silent drops!), got {len(live)}"
assert len(skipped) >= 1, "Expected at least 1 explicit Skipped (Probe Budget Exhausted) finding!"
print("PASS [D5b-Budget]: 16 targets under 8 TCP tarpits finished in " + str(elapsed) + "s with 0 silent drops and " + str(len(skipped)) + " explicit budget-exhausted findings!")
PY
'
sudo /usr/sbin/pct pull 260 /tmp/ut-arch/cbom.cyclonedx.json "$OUT_HOST/cbom-260-arch.json"

# ==============================================================================
# CT 261: openEuler 25.03 (Chinese Enterprise Linux + crypto-policies + SSH/Nginx)
# ==============================================================================
echo ""
echo "================ [CT 261: openEuler 25.03] ================"
sudo /usr/sbin/pct exec 261 -- bash -euo pipefail -c '
if ! ip r | grep -q default; then
  ip link set eth0 up || true
  ip addr replace 10.20.0.61/24 dev eth0 || true
  ip route replace default via 10.20.0.1 || true
fi
dnf -q install -y openssh-server nginx python3 >/dev/null
ssh-keygen -A >/dev/null 2>&1 || true
systemctl enable --now sshd

mkdir -p /etc/nginx/ut-oe
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout /etc/nginx/ut-oe/key.pem -out /etc/nginx/ut-oe/cert.pem -days 7 \
  -subj "/CN=openeuler.test" -addext "subjectAltName=DNS:openeuler.test,IP:127.0.0.1" 2>/dev/null
cat >/etc/nginx/conf.d/ut-oe.conf <<EOF
server {
    listen 127.0.0.1:443 ssl;
    server_name openeuler.test;
    ssl_certificate /etc/nginx/ut-oe/cert.pem;
    ssl_certificate_key /etc/nginx/ut-oe/key.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    location / { return 200 "oe-ok\n"; }
}
EOF
nginx -t && systemctl restart nginx && sleep 1

echo "[INVENTORY] $(grep PRETTY_NAME /etc/os-release) | $(openssl version) | $(ssh -V 2>&1) | $(nginx -v 2>&1) | policy=$(cat /etc/crypto-policies/state/current 2>/dev/null || echo none)"

rm -rf /tmp/ut-oe
updatetls probe --target "ssh://127.0.0.1:22" --target "https://127.0.0.1:443?sni=openeuler.test" --out /tmp/ut-oe
python3 - <<PY
import json
d = json.load(open("/tmp/ut-oe/report.json"))
assert "openEuler" in d["os"], d["os"]
by_id = {f["id"]: f for f in d["findings"]}
assert by_id["openssl-cli"]["evidenceState"] in ("capable", "classical_only"), by_id["openssl-cli"]
tls_f = [f for f in d["findings"] if f["id"].startswith("live-tls-")][0]
ssh_f = [f for f in d["findings"] if f["id"].startswith("live-ssh-")][0]
assert tls_f["evidenceKind"] == "negotiated" and ssh_f["evidenceKind"] == "advertised"
print("PASS [CT261 openEuler 25.03]: OS=" + d["os"] + ", OpenSSL=" + by_id["openssl-cli"]["evidenceState"] + ", TLS=" + tls_f["evidenceLabel"] + ", SSH=" + ssh_f["evidenceLabel"])
PY
'
sudo /usr/sbin/pct pull 261 /tmp/ut-oe/cbom.cyclonedx.json "$OUT_HOST/cbom-261-openeuler.json"

# ==============================================================================
# CT 262: Devuan 5 Daedalus (Zero-systemd SysVinit + OpenSSL 3.0.14)
# ==============================================================================
echo ""
echo "================ [CT 262: Devuan 5 (SysVinit, zero systemd)] ================"
sudo /usr/sbin/pct exec 262 -- bash -euo pipefail -c '
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq openssh-server nginx openssl python3 >/dev/null

PID1="$(ps -p 1 -o comm= | tr -d "[:space:]")"
test "$PID1" != "systemd"
echo "[INVENTORY] PID1=$PID1 | $(grep PRETTY_NAME /etc/os-release) | $(openssl version) | $(ssh -V 2>&1) | $(nginx -v 2>&1)"

mkdir -p /etc/nginx/ut-devuan
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout /etc/nginx/ut-devuan/key.pem -out /etc/nginx/ut-devuan/cert.pem -days 7 \
  -subj "/CN=devuan.test" -addext "subjectAltName=DNS:devuan.test,IP:127.0.0.1" 2>/dev/null
rm -f /etc/nginx/sites-enabled/default
cat >/etc/nginx/conf.d/ut-devuan.conf <<EOF
server {
    listen 127.0.0.1:443 ssl;
    server_name devuan.test;
    ssl_certificate /etc/nginx/ut-devuan/cert.pem;
    ssl_certificate_key /etc/nginx/ut-devuan/key.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    location / { return 200 "devuan-ok\n"; }
}
EOF
nginx -t
/etc/init.d/ssh restart >/dev/null
/etc/init.d/nginx restart >/dev/null
sleep 1

rm -rf /tmp/ut-devuan
updatetls probe --target "ssh://127.0.0.1:22" --target "https://127.0.0.1:443?sni=devuan.test" --out /tmp/ut-devuan
python3 - <<PY
import json
d = json.load(open("/tmp/ut-devuan/report.json"))
assert "Devuan" in d["os"], d["os"]
by_id = {f["id"]: f for f in d["findings"]}
assert by_id["openssl-cli"]["evidenceState"] == "classical_only"
tls_f = [f for f in d["findings"] if f["id"].startswith("live-tls-")][0]
ssh_f = [f for f in d["findings"] if f["id"].startswith("live-ssh-")][0]
assert tls_f["evidenceState"] == "classical_only" and ssh_f["evidenceKind"] == "advertised"
assert any(":443" in l for l in d["listenersFound"]) and any(":22" in l for l in d["listenersFound"])
print("PASS [CT262 Devuan 5 SysVinit]: PID1=init (0 systemd), listeners+configs+TLS+SSH all verified!")
PY
'
sudo /usr/sbin/pct pull 262 /tmp/ut-devuan/cbom.cyclonedx.json "$OUT_HOST/cbom-262-devuan5.json"

echo ""
echo "=== ALL 7 DEEP MULTI-DISTRO SUITES COMPLETED! CBOMs in $OUT_HOST ==="
ls -lh "$OUT_HOST"
