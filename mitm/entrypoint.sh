#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  MITM entrypoint — single-session transparent relay
#  Starts tshark capture, then the single-session proxy.
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

LISTEN_PORT="${LISTEN_PORT:-4433}"
TARGET_HOST="${TARGET_HOST:-172.28.0.20}"
TARGET_PORT="${TARGET_PORT:-4433}"
STRIP_GROUPS="${STRIP_GROUPS:-X25519MLKEM768,X25519Kyber768Draft00}"
CAPTURE="${CAPTURE:-true}"
PCAP_FILE="/artifacts/pqc_single_session.pcap"

echo "[mitm] Single-session relay starting"
echo "[mitm]   Listen       : 0.0.0.0:${LISTEN_PORT}"
echo "[mitm]   Forward      : ${TARGET_HOST}:${TARGET_PORT}"
echo "[mitm]   Strip groups : ${STRIP_GROUPS}"
echo ""

# ── Optional tshark capture ───────────────────────────────────────────────────
if [[ "${CAPTURE}" == "true" ]]; then
    echo "[mitm] Starting packet capture → ${PCAP_FILE}"
    tshark -i eth0 \
           -w "${PCAP_FILE}" \
           -f "tcp port ${LISTEN_PORT} or tcp port ${TARGET_PORT}" \
           2>/dev/null &
    TSHARK_PID=$!
    echo "[mitm] tshark PID: ${TSHARK_PID}"
    sleep 1   # let tshark open the interface before traffic arrives
fi

# ── Start the single-session relay ───────────────────────────────────────────
exec python3 /mitm/pqc_single_session_proxy.py \
    --listen-port  "${LISTEN_PORT}"  \
    --target-host  "${TARGET_HOST}"  \
    --target-port  "${TARGET_PORT}"  \
    --strip-groups "${STRIP_GROUPS}" \
    2>&1 | tee /artifacts/proxy_single.log
