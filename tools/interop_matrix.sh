#!/usr/bin/env bash
# interop_matrix.sh — Run local OpenSSL 3.x s_server interop tests (E1-E10)
# against tools/tls_probe on slmacpro (10.6.8).
#
# Usage:
#   bash tools/interop_matrix.sh [--dyld-fw /tmp/testfw] [--only E9] [--ssh-host slmacpro]
#                               [--arch x86_64|i386] [--openssl /path/to/openssl]
#
# --arch i386 runs the client probe as 32-bit. The RSA key-exchange cases matter
# there: the libcrypto fallback in SSLEncodeRSAKeyExchange stores n/e at
# per-architecture rsa_st offsets, and E4i only runs with --arch i386.
#
# Server runs on this Mac's LAN IP (detected via ipconfig / route); client runs
# on slmacpro via SSH against <LAN_IP>:<PORT> with --no-trust.

set -euo pipefail

TOOLS_DIR="$(cd "$(dirname "$0")" && pwd)"
OPENSSL="${OPENSSL:-/opt/homebrew/opt/openssl@3/bin/openssl}"
SSH_HOST="slmacpro"
DYLD_FW=""
ONLY=""
PORT=18443
ARCH="x86_64"

while [ $# -gt 0 ]; do
  case "$1" in
    --dyld-fw)  DYLD_FW="$2"; shift 2 ;;
    --only)     ONLY="$2"; shift 2 ;;
    --ssh-host) SSH_HOST="$2"; shift 2 ;;
    --port)     PORT="$2"; shift 2 ;;
    --openssl)  OPENSSL="$2"; shift 2 ;;
    --arch)     ARCH="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

# Pick local LAN IP reachable by slmacpro
LAN_IP=$(ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null || true)
if [ -z "$LAN_IP" ]; then
  LAN_IP=$(route -n get slmacpro.local 2>/dev/null | awk '/interface:/{iface=$2} END{if(iface) system("ipconfig getifaddr " iface)}' || true)
fi
[ -n "$LAN_IP" ] || { echo "FATAL: cannot determine local LAN IP" >&2; exit 1; }

# ARCH is interpolated into an ssh command line on the client host: accept the
# two architectures this harness supports and nothing else.
case "$ARCH" in
  x86_64|i386) ;;
  *) echo "FATAL: --arch must be x86_64 or i386 (got '$ARCH')" >&2; exit 2 ;;
esac

WORK=$(mktemp -d -t interop_tls)
SERVER_PID=""
cleanup() {
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

echo "=== Interop matrix: server=$LAN_IP:$PORT ($("$OPENSSL" version)) client=$SSH_HOST arch=$ARCH dyld='$DYLD_FW' ==="

# Generate self-signed RSA and ECDSA test certificates
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -days 2 \
  -keyout "$WORK/rsa.key" -out "$WORK/rsa.crt" \
  -subj "/CN=$LAN_IP" -addext "subjectAltName=IP:$LAN_IP" 2>/dev/null
"$OPENSSL" ecparam -name prime256v1 -genkey -noout -out "$WORK/ec.key" 2>/dev/null
"$OPENSSL" req -x509 -key "$WORK/ec.key" -out "$WORK/ec.crt" -days 2 \
  -subj "/CN=$LAN_IP" -addext "subjectAltName=IP:$LAN_IP" 2>/dev/null

# 256 KB payload file for E9
dd if=/dev/zero bs=1024 count=256 2>/dev/null | tr '\0' 'A' > "$WORK/big"

# Deploy & compile tls_probe on slmacpro
ssh -o ConnectTimeout=10 "$SSH_HOST" "mkdir -p ~/tls-probe"
scp -q "$TOOLS_DIR/tls_probe.c" "$SSH_HOST:~/tls-probe/"
ssh -o ConnectTimeout=10 "$SSH_HOST" \
  "cd ~/tls-probe && /Developer/usr/bin/llvm-gcc-4.2 -arch $ARCH -mmacosx-version-min=10.6 -std=gnu99 -O2 -Wall -o tls_probe tls_probe.c -framework Security -framework CoreFoundation"

PASS=0
FAIL=0

run_case() {
  local id="$1"
  local desc="$2"
  local cert="$3"
  local key="$4"
  local srv_args="$5"
  local probe_args="$6"
  local py_check="$7"

  if [ -n "$ONLY" ] && [ "$ONLY" != "$id" ]; then
    return 0
  fi
  if [ "$id" = "E4i" ] && [ "$ARCH" != "i386" ]; then
    echo "  SKIP E4i — needs --arch i386"
    return 0
  fi

  local srv_log="$WORK/srv_${id}.log"
  local srv_dir="$WORK"
  # shellcheck disable=SC2086
  (cd "$srv_dir" && exec "$OPENSSL" s_server -accept "$PORT" -cert "$cert" -key "$key" $srv_args >"$srv_log" 2>&1) &
  SERVER_PID=$!
  sleep 0.6

  local env_pfx=""
  [ -n "$DYLD_FW" ] && env_pfx="DYLD_FRAMEWORK_PATH=$DYLD_FW "

  local out
  out=$(ssh -o ConnectTimeout=10 "$SSH_HOST" \
    "printf '%s\n' '$LAN_IP' | ${env_pfx}~/tls-probe/tls_probe --port $PORT --no-trust --json $probe_args" 2>/dev/null || true)

  kill "$SERVER_PID" 2>/dev/null || true
  wait "$SERVER_PID" 2>/dev/null || true
  SERVER_PID=""

  if python3 - "$out" "$srv_log" "$py_check" <<'PYEOF'
import json, sys
raw, srv_log, expr = sys.argv[1], sys.argv[2], sys.argv[3]
lines = [l for l in raw.splitlines() if l.strip().startswith("{")]
if not lines:
    print(f"NO JSON OUTPUT (raw={raw!r})")
    sys.exit(1)
d = json.loads(lines[-1])
slog = open(srv_log, errors="ignore").read()
ok = bool(eval(expr, {"d": d, "slog": slog}))
if not ok:
    print(f"ASSERT FAILED: {expr}\n  probe={d}\n  server_tail={slog[-400:]!r}")
    sys.exit(1)
print(f"proto={d['protocol']} cipher={d['cipher']} ems={d['ems']} ri={d['ri']} resumed={d['resumed']} http={d['http_status']} bytes={d['http_bytes']}")
PYEOF
  then
    echo "  PASS $id — $desc"
    PASS=$((PASS + 1))
  else
    echo "  FAIL $id — $desc"
    FAIL=$((FAIL + 1))
  fi
}

# E1: TLS 1.2 without EMS (SCSV acked)
run_case E1 "TLS 1.2 -no_ems (ems=0 ri=1)" "$WORK/rsa.crt" "$WORK/rsa.key" \
  "-tls1_2 -no_ems -www" "--method GET" \
  "d['status']=='ok' and d['protocol']=='TLS1.2' and d['ems']==0 and d['ri']==1"

# E2: TLS 1.2 with EMS (SHA-256 PRF)
run_case E2 "TLS 1.2 + EMS SHA-256 (ems=1 ri=1)" "$WORK/rsa.crt" "$WORK/rsa.key" \
  "-tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256 -www" "--method GET" \
  "d['status']=='ok' and d['protocol']=='TLS1.2' and d['ems']==1 and d['ri']==1"

# E3: TLS 1.2 + EMS SHA-384 (48-byte session_hash)
run_case E3 "TLS 1.2 + EMS SHA-384 (0xC030)" "$WORK/rsa.crt" "$WORK/rsa.key" \
  "-tls1_2 -cipher ECDHE-RSA-AES256-GCM-SHA384 -groups P-256 -www" "--method GET" \
  "d['status']=='ok' and d['cipher']=='0xC030' and d['ems']==1 and d['ri']==1"

# E4a: RSA key exchange + AES-128-GCM + EMS
run_case E4a "TLS 1.2 RSA-KX AES-128-GCM + EMS" "$WORK/rsa.crt" "$WORK/rsa.key" \
  "-tls1_2 -cipher AES128-GCM-SHA256 -www" "--method GET" \
  "d['status']=='ok' and d['cipher']=='0x009C' and d['ems']==1"

# E4i: RSA key exchange as a 32-bit client. SSLEncodeRSAKeyExchange's libcrypto
# fallback writes n/e into rsa_st at offsets derived from a mirror of the 0.9.8
# struct head; the former hard-coded x86_64 offsets (32/40) left rsa->n NULL on
# i386 and RSA_public_encrypt crashed in BN_num_bits (SIGBUS at 0x4). Only runs
# with --arch i386; see tests/rsa-kx-offset-check.c for the offset check itself.
run_case E4i "TLS 1.2 RSA-KX AES-128-CBC-SHA256 as i386 (rsa_st n/e offsets)" "$WORK/rsa.crt" "$WORK/rsa.key" \
  "-tls1_2 -cipher AES128-SHA256 -www" "--method GET" \
  "d['status']=='ok' and d['cipher']=='0x003C' and d['arch']=='i386'"

# E4b: ECDHE-RSA-AES128-SHA256 (CBC) + EMS
run_case E4b "TLS 1.2 CBC-SHA256 + EMS" "$WORK/rsa.crt" "$WORK/rsa.key" \
  "-tls1_2 -cipher ECDHE-RSA-AES128-SHA256 -www" "--method GET" \
  "d['status']=='ok' and d['cipher']=='0xC027' and d['ems']==1"

# E5: ECDSA leaf + ECDHE-ECDSA-AES128-GCM-SHA256 + EMS
run_case E5 "TLS 1.2 ECDSA + EMS" "$WORK/ec.crt" "$WORK/ec.key" \
  "-tls1_2 -cipher ECDHE-ECDSA-AES128-GCM-SHA256 -www" "--method GET" \
  "d['status']=='ok' and d['cipher']=='0xC02B' and d['ems']==1"

# E6a: TLS 1.0 + EMS (MD5||SHA1 session_hash in tls1Callouts)
run_case E6a "TLS 1.0 + EMS (tls1Callouts)" "$WORK/rsa.crt" "$WORK/rsa.key" \
  "-tls1 -cipher ECDHE-RSA-AES128-SHA:@SECLEVEL=0 -www" "--method GET" \
  "d['status']=='ok' and d['protocol']=='TLS1.0' and d['ems']==1 and d['ri']==1"

# E6b: TLS 1.1 + EMS (MD5||SHA1 session_hash in tls1Callouts)
run_case E6b "TLS 1.1 + EMS (tls1Callouts)" "$WORK/rsa.crt" "$WORK/rsa.key" \
  "-tls1_1 -cipher ECDHE-RSA-AES128-SHA:@SECLEVEL=0 -www" "--method GET" \
  "d['status']=='ok' and d['protocol']=='TLS1.1' and d['ems']==1 and d['ri']==1"

# E7: Session resumption with EMS (--resume 2)
run_case E7 "TLS 1.2 session resumption + EMS" "$WORK/rsa.crt" "$WORK/rsa.key" \
  "-tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256 -www" "--method GET --resume 2" \
  "d['status']=='ok' and d['resumed']==1 and d['ems']==1 and d['ri']==1"

# E8: Server-initiated secure renegotiation on a PERSISTENT connection.
# `s_server -www` is NOT a valid harness for this: it sends HelloRequest inside
# the /reneg response and then closes immediately, so the renegotiation can never
# complete. Instead drive interactive s_server through a pty and press 'r'
# (server-initiated renegotiation) once the client's HTTP request arrives.
run_case_reneg() {
  if [ -n "$ONLY" ] && [ "$ONLY" != "E8" ]; then
    return 0
  fi
  local srv_log="$WORK/srv_E8.log"
  local env_pfx=""
  [ -n "$DYLD_FW" ] && env_pfx="DYLD_FRAMEWORK_PATH=$DYLD_FW "

  python3 - "$OPENSSL" "$WORK/rsa.crt" "$WORK/rsa.key" "$PORT" "$srv_log" <<'PYEOF' > "$WORK/e8_driver.log" 2>&1 &
import os, pty, select, sys, time, subprocess
openssl, crt, key, port, log = sys.argv[1:6]
master, slave = pty.openpty()
logf = open(log, "wb")
p = subprocess.Popen(
    [openssl, "s_server", "-accept", port, "-cert", crt, "-key", key,
     "-tls1_2", "-cipher", "ECDHE-RSA-AES128-GCM-SHA256", "-msg", "-naccept", "1"],
    stdin=slave, stdout=slave, stderr=slave, close_fds=True)
os.close(slave)
buf = b""
sent_r = False
deadline = time.time() + 30
while time.time() < deadline and p.poll() is None:
    r, _, _ = select.select([master], [], [], 0.5)
    if r:
        try:
            chunk = os.read(master, 65536)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        logf.write(chunk); logf.flush()
    if not sent_r and b"GET / " in buf:
        time.sleep(0.3)
        os.write(master, b"r\n")
        sent_r = True
    if sent_r and b"server renegotiates" in buf:
        time.sleep(1.0)
        break
time.sleep(1.0)
while True:
    r, _, _ = select.select([master], [], [], 0.3)
    if not r: break
    try:
        chunk = os.read(master, 65536)
    except OSError: break
    if not chunk: break
    buf += chunk
    logf.write(chunk); logf.flush()
logf.close()
try: p.kill()
except Exception: pass
PYEOF
  DRIVER_PID=$!
  sleep 1.5

  local out
  out=$(ssh -o ConnectTimeout=10 "$SSH_HOST" \
    "printf '%s\n' '$LAN_IP' | ${env_pfx}~/tls-probe/tls_probe --port $PORT --no-trust --json --method GET --http-timeout 8" 2>/dev/null || true)
  wait "$DRIVER_PID" 2>/dev/null || true

  if python3 - "$out" "$srv_log" <<'PYEOF'
import json, sys
raw, srv_log = sys.argv[1], sys.argv[2]
lines = [l for l in raw.splitlines() if l.strip().startswith("{")]
slog = open(srv_log, errors="ignore").read()
# Success criteria: both initial and renegotiation handshakes completed
# (2x ClientHello and 4x Finished: client+server for each handshake) with no alert.
reneg_ok = ("server renegotiates" in slog) and ("RENEGOTIATING" in slog or "SSL_accept()" in slog)
no_fatal = "error:" not in slog and "fatal" not in slog.lower()
client_hello_seen = slog.count("ClientHello") >= 2
finished_count = slog.count(", Finished")
reneg_finished = finished_count >= 4
ok = reneg_ok and no_fatal and client_hello_seen and reneg_finished
d = json.loads(lines[-1]) if lines else {}
if not ok:
    print(f"ASSERT FAILED: reneg_ok={reneg_ok} no_fatal={no_fatal} client_hello_seen={client_hello_seen} finished_count={finished_count}\n  probe={d}\n  server_tail={slog[-600:]!r}")
    sys.exit(1)
print(f"renegotiation completed server-side (2x ClientHello, {finished_count}x Finished, no alert); client={d.get('status')} ems={d.get('ems')} ri={d.get('ri')}")
PYEOF
  then
    echo "  PASS E8 — TLS 1.2 secure renegotiation (persistent connection)"
    PASS=$((PASS + 1))
  else
    echo "  FAIL E8 — TLS 1.2 secure renegotiation (persistent connection)"
    FAIL=$((FAIL + 1))
  fi
}

run_case_reneg

# E9: 256 KB body transfer across >4096-byte records (validates short-read IO callback)
run_case E9 "256 KB full-body short-read validation" "$WORK/rsa.crt" "$WORK/rsa.key" \
  "-tls1_2 -WWW" "--method GET --http-path /big --full-body" \
  "d['status']=='ok' and d['http_status']==200 and d['http_bytes']==262144"

# E10: TLS 1.0 without EMS (pre-patch behaviour preserved)
run_case E10 "TLS 1.0 -no_ems" "$WORK/rsa.crt" "$WORK/rsa.key" \
  "-tls1 -no_ems -cipher ECDHE-RSA-AES128-SHA:@SECLEVEL=0 -www" "--method GET" \
  "d['status']=='ok' and d['protocol']=='TLS1.0' and d['ems']==0 and d['ri']==1"

echo "=== SUMMARY: PASS=$PASS FAIL=$FAIL ==="
[ "$FAIL" -eq 0 ]
