#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  SERVER entrypoint
#  1. Generates a self-signed RSA certificate (classical cert, PQC is in KEM)
#  2. Verifies OQS provider loads and X25519MLKEM768 is available
#  3. Starts openssl s_server advertising PQC + classical groups
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

OPENSSL="${INSTALL_PREFIX}/bin/openssl"
OSSL_CONF="/etc/oqssa/openssl.cnf"
CERT_DIR="/etc/ssl/pqclab"
LISTEN_PORT="${LISTEN_PORT:-4433}"

# Fix provider module path in config (handles non-standard install prefixes)
sed -i "s|module = /opt/oqssa|module = ${INSTALL_PREFIX}|g" "${OSSL_CONF}"

# ── Generate server key + self-signed cert ────────────────────────────────────
mkdir -p "${CERT_DIR}"
if [[ ! -f "${CERT_DIR}/server.crt" ]]; then
    echo "[server] Generating RSA-3072 certificate..."
    OPENSSL_CONF="${OSSL_CONF}" "${OPENSSL}" req -x509 \
        -newkey rsa:3072 \
        -keyout "${CERT_DIR}/server.key" \
        -out    "${CERT_DIR}/server.crt" \
        -days 3650 -nodes \
        -subj "/CN=pqclab.local/O=PQC Lab/C=ES" \
        2>/dev/null
    echo "[server] Certificate generated: ${CERT_DIR}/server.crt"
fi

# Copy cert to artifacts volume so the client can use it as CA
cp "${CERT_DIR}/server.crt" /artifacts/server.crt 2>/dev/null || true

# ── Verify OQS provider ───────────────────────────────────────────────────────
echo "[server] Available KEM algorithms (OQS):"
OPENSSL_CONF="${OSSL_CONF}" "${OPENSSL}" list -kem-algorithms 2>/dev/null \
    | grep -i "mlkem\|kyber" || echo "  (none found — check provider build)"

echo "[server] Named groups available:"
OPENSSL_CONF="${OSSL_CONF}" "${OPENSSL}" list -providers \
    -provider-path "${INSTALL_PREFIX}/lib/ossl-modules" \
    -provider oqsprovider 2>/dev/null | head -5

# ── Start s_server ────────────────────────────────────────────────────────────
# Groups ordered: PQC hybrid first, then classical fallback.
# The server WILL select X25519 if that's all the ClientHello offers (the attack).
echo ""
echo "[server] ┌──────────────────────────────────────────────────────────────┐"
echo "[server] │  TLS 1.3 server ready on port ${LISTEN_PORT}                          │"
echo "[server] │  Advertised groups: X25519MLKEM768 > X25519 > P-256          │"
echo "[server] │  Waiting for connections…                                    │"
echo "[server] └──────────────────────────────────────────────────────────────┘"

exec env OPENSSL_CONF="${OSSL_CONF}" "${OPENSSL}" s_server \
    -provider oqsprovider -provider default \
    -cert   "${CERT_DIR}/server.crt" \
    -key    "${CERT_DIR}/server.key" \
    -groups "X25519MLKEM768:X25519:P-256:P-384" \
    -tls1_3 \
    -WWW \
    -port "${LISTEN_PORT}" \
    2>&1 | tee /artifacts/server.log
