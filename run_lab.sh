#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  run_lab.sh — Single-session transcript-divergence lab controller
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

COMPOSE="docker compose"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

usage() {
    cat <<EOF
Usage: $(basename "$0") <command>

Commands:
  build     Build all Docker images (first run: ~15-20 min)
  up        Start server + relay in background
  run       Run the client (single-session test)
  pcap      Analyse the saved .pcap with tshark
  artifacts Show saved artifacts
  down      Stop all containers
  clean     Remove containers, images, volumes

Expected output when run:
  The server will select X25519 (classical) — KEM downgrade succeeded.
  The client will abort with decrypt_error — Finished MAC mismatch detected.
  Wireshark / tshark will show the Alert frame after the ServerHello.
EOF
    exit 1
}

cmd="${1:-}"

case "${cmd}" in
    build)
        echo "[lab] Building images..."
        ${COMPOSE} build
        ;;
    up)
        echo "[lab] Starting server + relay..."
        ${COMPOSE} up -d server relay
        echo "[lab] Waiting for server to be ready..."
        ${COMPOSE} wait server 2>/dev/null || true
        sleep 3
        echo "[lab] Ready."
        ;;
    run)
        echo "[lab] Running single-session test..."
        echo ""
        echo "  What to observe:"
        echo "  1. Proxy log: ClientHello rewritten, X25519MLKEM768 stripped"
        echo "  2. Client log: Server selected X25519 — then decrypt_error"
        echo "  3. PCAP: ServerHello(X25519) followed by Alert(fatal)"
        echo ""
        ${COMPOSE} run --rm client
        ;;
    pcap)
        PCAP="./artifacts/pqc_single_session.pcap"
        if [[ ! -f "${PCAP}" ]]; then
            # Try to copy from Docker volume
            docker cp pqc-relay:/artifacts/pqc_single_session.pcap ./artifacts/ 2>/dev/null || true
        fi
        if [[ ! -f "${PCAP}" ]]; then
            echo "[lab] No pcap found at ${PCAP}"
            echo "[lab] Run './run_lab.sh run' first."
            exit 1
        fi
        echo "[lab] TLS handshake frames in ${PCAP}:"
        echo ""
        tshark -r "${PCAP}" \
            -Y "tls.handshake or tls.alert" \
            -T fields \
            -e frame.number \
            -e ip.src \
            -e ip.dst \
            -e tls.handshake.type \
            -e tls.handshake.extensions_supported_group \
            -e tls.alert.desc \
            -E header=y \
            2>/dev/null
        echo ""
        echo "[lab] Key frames to look for:"
        echo "  HandshakeType=1  (ClientHello)  — with X25519MLKEM768 in supported_groups"
        echo "  HandshakeType=1  (ClientHello)  — WITHOUT X25519MLKEM768 (rewritten by relay)"
        echo "  HandshakeType=2  (ServerHello)  — server selected X25519"
        echo "  Alert desc=51    (decrypt_error) — Finished MAC failed"
        ;;
    artifacts)
        echo "[lab] Artifacts:"
        ls -lh ./artifacts/ 2>/dev/null || \
            docker run --rm -v pqcgap_single_artifacts:/artifacts ubuntu ls -lh /artifacts
        ;;
    down)
        ${COMPOSE} down
        ;;
    clean)
        ${COMPOSE} down --rmi all --volumes --remove-orphans
        ;;
    *)
        usage
        ;;
esac
