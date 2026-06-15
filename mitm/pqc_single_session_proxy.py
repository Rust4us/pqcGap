#!/usr/bin/env python3
"""
pqc_single_session_proxy.py
════════════════════════════
Single-session transparent TCP relay that rewrites the TLS 1.3 ClientHello
in-flight, stripping PQC hybrid KEM groups from supported_groups.

PURPOSE — What this proxy demonstrates
───────────────────────────────────────
Unlike the two-session MITM proxy (pqc_downgrade_proxy.py), this relay
operates within a SINGLE TCP connection: client bytes flow through to the
server and server bytes flow back to the client without terminating either
TLS session.

The proxy rewrites the ClientHello at the TLS record layer before forwarding
it to the server. The server therefore negotiates a classical group (X25519)
instead of the PQC hybrid (X25519MLKEM768).

EXPECTED OUTCOME — Why the handshake FAILS
───────────────────────────────────────────
TLS 1.3 (RFC 8446 §4.4.4) requires both peers to verify the Finished MAC,
which is computed over the full handshake transcript hash (§4.4.1):

    Finished.verify_data = HMAC(
        finished_key,
        Transcript-Hash(Handshake Context)
    )

In this single-session scenario, the transcript diverges immediately:

  • The SERVER hashes the MODIFIED ClientHello (the one it received).
  • The CLIENT hashes its ORIGINAL ClientHello (the one it sent).

The server's Finished MAC is therefore computed over a different transcript
than the one the client holds.  When the client verifies the server's
Finished message, the HMAC does not match → the client sends a
decrypt_error alert (level: fatal) and aborts the connection.

FORENSIC EVIDENCE visible in the .pcap
────────────────────────────────────────
  Frame A  (client → proxy → server, plaintext):
    ClientHello with supported_groups = {X25519MLKEM768, X25519, P-256}
    ← this is the ORIGINAL, before rewrite

  Frame B  (proxy → server, plaintext):
    ClientHello with supported_groups = {X25519, P-256}
    ← the rewritten version the server actually processes

  Frame C  (server → client):
    ServerHello selecting X25519  ← classical downgrade succeeded at KEM level

  Frame D  (client → server):
    Alert: Level=fatal, Description=decrypt_error (or bad_record_mac)
    ← Finished verification failed; transcript divergence detected

This sequence proves:
  1. The KEM downgrade DID occur (server chose X25519, not X25519MLKEM768).
  2. The Finished mechanism DETECTED the transcript manipulation.
  3. The connection was ABORTED — the downgrade was not silent.
  4. Therefore, a silent downgrade REQUIRES the two-session model where
     the attacker holds a trusted certificate.

Usage:
    python3 pqc_single_session_proxy.py \\
        --listen-port 4433 \\
        --target-host 172.28.0.20 \\
        --target-port 4433 \\
        --strip-groups X25519MLKEM768,X25519Kyber768Draft00
"""

from __future__ import annotations

import argparse
import logging
import os
import socket
import struct
import threading
from typing import Optional

# ── Logging ────────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  [%(threadName)s]  %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("pqc-single-proxy")

# ── Named group registry ───────────────────────────────────────────────────────
#   Source: IANA TLS Parameters + OQS draft allocations
NAMED_GROUPS: dict[str, int] = {
    # ── Classical ──────────────────────────────────────────────────────────────
    "secp256r1":             0x0017,
    "secp384r1":             0x0018,
    "secp521r1":             0x0019,
    "x25519":                0x001D,
    "x448":                  0x001E,
    "ffdhe2048":             0x0100,
    "ffdhe3072":             0x0101,
    "ffdhe4096":             0x0102,
    # ── Hybrid PQC — ML-KEM (NIST FIPS 203, formerly Kyber) ───────────────────
    "X25519MLKEM768":        0x11EC,
    "SecP256r1MLKEM768":     0x11EB,
    "X25519MLKEM512":        0x11ED,
    "X25519MLKEM1024":       0x11EE,
    # ── Hybrid PQC — Kyber (pre-standardisation OQS drafts) ───────────────────
    "X25519Kyber768Draft00": 0x6399,
    "SecP256r1Kyber768":     0x639A,
}
GROUP_NAMES: dict[int, str] = {v: k for k, v in NAMED_GROUPS.items()}

# ── TLS constants ──────────────────────────────────────────────────────────────
TLS_RECORD_HDR_LEN    = 5    # content_type(1) + version(2) + length(2)
TLS_HS_HDR_LEN        = 4    # msg_type(1) + length(3)

TLS_CONTENT_HANDSHAKE = 0x16
TLS_HS_CLIENT_HELLO   = 0x01
TLS_HS_SERVER_HELLO   = 0x02

EXT_SUPPORTED_GROUPS  = 0x000A
EXT_KEY_SHARE         = 0x0033

# ── Low-level I/O ──────────────────────────────────────────────────────────────

def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError(f"EOF after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def recv_tls_record(sock: socket.socket) -> tuple[int, int, bytes]:
    hdr = recv_exact(sock, TLS_RECORD_HDR_LEN)
    ct, ver, plen = struct.unpack("!BHH", hdr)
    payload = recv_exact(sock, plen)
    return ct, ver, payload


def encode_tls_record(ct: int, ver: int, payload: bytes) -> bytes:
    return struct.pack("!BHH", ct, ver, len(payload)) + payload


# ── ClientHello rewriting ──────────────────────────────────────────────────────

def rewrite_supported_groups(ext_data: bytes, strip_ids: frozenset[int]) -> bytes:
    """
    Remove strip_ids entries from the supported_groups extension value.

    Wire format (RFC 8446 §4.2.7):
        NamedGroupList:
            named_group_list_len  : uint16
            named_group_list[]    : uint16 each
    """
    if len(ext_data) < 2:
        return ext_data

    list_len = struct.unpack("!H", ext_data[:2])[0]
    raw      = ext_data[2: 2 + list_len]
    tail     = ext_data[2 + list_len:]

    original = [struct.unpack("!H", raw[i:i+2])[0] for i in range(0, len(raw)-1, 2)]

    log.info("  supported_groups before: %s",
             ", ".join(GROUP_NAMES.get(g, f"0x{g:04X}") for g in original))

    kept = []
    for gid in original:
        name = GROUP_NAMES.get(gid, f"0x{gid:04X}")
        if gid in strip_ids:
            log.info("  ✂  STRIP  %s (0x%04X)", name, gid)
        else:
            log.info("  ✔  keep   %s (0x%04X)", name, gid)
            kept.append(gid)

    if not kept:
        log.warning("  ⚠  ALL groups stripped — server will reject ClientHello")

    log.info("  supported_groups after:  %s",
             ", ".join(GROUP_NAMES.get(g, f"0x{g:04X}") for g in kept))

    new_raw = b"".join(struct.pack("!H", g) for g in kept)
    return struct.pack("!H", len(new_raw)) + new_raw + tail


def rewrite_key_share(ext_data: bytes, strip_ids: frozenset[int]) -> bytes:
    """
    Remove key_share entries whose group is in strip_ids.

    Wire format (RFC 8446 §4.2.8, client KeyShareClientHello):
        client_shares_len  : uint16
        KeyShareEntry[]:
            group          : uint16
            key_exchange   : opaque <1..2^16-1>  (uint16 length + bytes)
    """
    if len(ext_data) < 2:
        return ext_data

    shares_len = struct.unpack("!H", ext_data[:2])[0]
    pos        = 2
    end        = 2 + shares_len
    tail       = ext_data[end:]

    kept = bytearray()
    while pos < end:
        if pos + 4 > end:
            break
        group  = struct.unpack("!H", ext_data[pos:pos+2])[0]
        ke_len = struct.unpack("!H", ext_data[pos+2:pos+4])[0]
        ke     = ext_data[pos+4: pos+4+ke_len]
        pos   += 4 + ke_len

        name = GROUP_NAMES.get(group, f"0x{group:04X}")
        if group in strip_ids:
            log.info("  ✂  STRIP  key_share for %s (0x%04X)", name, group)
        else:
            log.info("  ✔  keep   key_share for %s (0x%04X)", name, group)
            kept += struct.pack("!HH", group, ke_len) + ke

    return struct.pack("!H", len(kept)) + bytes(kept) + tail


def rewrite_extensions(ext_block: bytes, strip_ids: frozenset[int]) -> bytes:
    out = bytearray()
    pos = 0
    while pos < len(ext_block):
        if pos + 4 > len(ext_block):
            out.extend(ext_block[pos:])
            break
        ext_type = struct.unpack("!H", ext_block[pos:pos+2])[0]
        ext_len  = struct.unpack("!H", ext_block[pos+2:pos+4])[0]
        ext_data = ext_block[pos+4: pos+4+ext_len]
        pos += 4 + ext_len

        if ext_type == EXT_SUPPORTED_GROUPS:
            log.info("[+] Found supported_groups (type=0x%04X, %d bytes)", ext_type, ext_len)
            ext_data = rewrite_supported_groups(ext_data, strip_ids)
        elif ext_type == EXT_KEY_SHARE:
            log.info("[+] Found key_share (type=0x%04X, %d bytes)", ext_type, ext_len)
            ext_data = rewrite_key_share(ext_data, strip_ids)

        out += struct.pack("!HH", ext_type, len(ext_data)) + ext_data

    return bytes(out)


def rewrite_client_hello(hs_body: bytes, strip_ids: frozenset[int]) -> bytes:
    """
    Parse ClientHello body (RFC 8446 §4.1.2) and rewrite extensions.
    Returns the modified body.
    """
    pos = 0
    if len(hs_body) < 34:
        return hs_body

    pos += 34                                          # legacy_version + random
    sid_len  = hs_body[pos]; pos += 1 + sid_len        # session_id
    cs_len   = struct.unpack("!H", hs_body[pos:pos+2])[0]; pos += 2 + cs_len  # ciphers
    comp_len = hs_body[pos]; pos += 1 + comp_len       # compression

    if pos + 2 > len(hs_body):
        return hs_body

    ext_total = struct.unpack("!H", hs_body[pos:pos+2])[0]
    ext_start = pos + 2
    ext_block = hs_body[ext_start: ext_start + ext_total]
    tail      = hs_body[ext_start + ext_total:]

    new_ext = rewrite_extensions(ext_block, strip_ids)

    return (
        hs_body[:pos]
        + struct.pack("!H", len(new_ext))
        + new_ext
        + tail
    )


def maybe_rewrite_record(payload: bytes, strip_ids: frozenset[int]) -> bytes:
    """Rewrite a Handshake record if it contains a ClientHello."""
    if len(payload) < TLS_HS_HDR_LEN:
        return payload

    hs_type = payload[0]
    hs_len  = struct.unpack("!I", b"\x00" + payload[1:4])[0]
    hs_body = payload[4: 4 + hs_len]
    hs_tail = payload[4 + hs_len:]

    if hs_type != TLS_HS_CLIENT_HELLO:
        return payload

    log.info("=" * 64)
    log.info("Intercepted ClientHello — rewriting in single TCP stream")
    log.info("NOTE: Finished MAC will FAIL — transcripts will diverge")
    log.info("=" * 64)

    new_body = rewrite_client_hello(hs_body, strip_ids)
    new_len  = struct.pack("!I", len(new_body))[1:]  # 3-byte big-endian

    new_payload = bytes([hs_type]) + new_len + new_body + hs_tail

    orig_size = len(payload)
    new_size  = len(new_payload)
    log.info("ClientHello rewritten: %d bytes → %d bytes (Δ%+d)",
             orig_size, new_size, new_size - orig_size)
    log.info("=" * 64)
    log.info("")
    log.info("EXPECTED: server will select X25519 (classical downgrade)")
    log.info("EXPECTED: client will abort with decrypt_error alert")
    log.info("EXPECTED: Wireshark will show Alert(fatal, decrypt_error)")
    log.info("")

    return new_payload


# ── Single-session relay ───────────────────────────────────────────────────────

class SingleSessionRelay(threading.Thread):
    """
    Relay one TCP connection client ↔ server, rewriting the first ClientHello.

    This is intentionally NOT a TLS terminator.  Both the client and the
    server maintain their own TLS state machines; the proxy only manipulates
    bytes at the record boundary before the cryptographic context exists.

    After the ClientHello rewrite, all subsequent records are forwarded
    verbatim in both directions.  The TLS Finished exchange will then cause
    the client to abort the session (decrypt_error) because the server's
    Finished was computed over the modified transcript.
    """

    _lock  = threading.Lock()
    _count = 0

    def __init__(
        self,
        client_sock: socket.socket,
        target_host: str,
        target_port: int,
        strip_ids: frozenset[int],
    ):
        with SingleSessionRelay._lock:
            SingleSessionRelay._count += 1
            idx = SingleSessionRelay._count
        super().__init__(name=f"relay-{idx}", daemon=True)
        self.client_sock = client_sock
        self.target_host = target_host
        self.target_port = target_port
        self.strip_ids   = strip_ids
        self._rewritten  = False
        self._rw_lock    = threading.Lock()

    # ── Raw byte relay (post-handshake) ───────────────────────────────────────

    def _raw_pump(self, src: socket.socket, dst: socket.socket, tag: str):
        """Forward raw bytes without record parsing (used after rewrite)."""
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        log.debug("%s  stream closed", tag)

    # ── TLS record relay (pre-rewrite) ────────────────────────────────────────

    def _relay_record(
        self,
        src: socket.socket,
        dst: socket.socket,
        direction: str,
    ) -> bool:
        """
        Read one TLS record from src, optionally rewrite, send to dst.
        Returns True while the connection is live, False on EOF/error.
        """
        try:
            ct, ver, payload = recv_tls_record(src)
        except ConnectionError as exc:
            log.debug("%s  EOF: %s", direction, exc)
            return False

        if direction == "C→S" and ct == TLS_CONTENT_HANDSHAKE:
            with self._rw_lock:
                if not self._rewritten:
                    payload = maybe_rewrite_record(payload, self.strip_ids)
                    self._rewritten = True

        wire = encode_tls_record(ct, ver, payload)
        try:
            dst.sendall(wire)
        except OSError as exc:
            log.debug("%s  send error: %s", direction, exc)
            return False
        return True

    def run(self):
        peer = self.client_sock.getpeername()
        log.info("New connection from %s:%d", *peer)

        try:
            srv = socket.create_connection(
                (self.target_host, self.target_port), timeout=10
            )
        except OSError as exc:
            log.error("Cannot reach server %s:%d — %s",
                      self.target_host, self.target_port, exc)
            self.client_sock.close()
            return

        for s in (self.client_sock, srv):
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        # ── Phase 1: intercept ClientHello record-by-record ───────────────────
        # We relay C→S TLS records until the ClientHello has been rewritten,
        # then hand off to raw pumps for the rest of the handshake and data.
        #
        # The S→C direction is already a raw relay from the start because
        # we never need to modify server traffic.

        # Start S→C raw relay immediately (server may send data before we
        # finish the ClientHello — unlikely in TLS 1.3 but defensive).
        t_s2c = threading.Thread(
            target=self._raw_pump,
            args=(srv, self.client_sock, "S→C"),
            daemon=True,
            name=f"{self.name}-s2c",
        )
        t_s2c.start()

        # C→S: relay record-by-record until the first ClientHello is done,
        # then switch to raw relay for the rest.
        try:
            while not self._rewritten:
                if not self._relay_record(self.client_sock, srv, "C→S"):
                    break
        except Exception as exc:
            log.warning("C→S record relay error: %s", exc)

        # After rewrite: raw pump for remaining C→S traffic.
        self._raw_pump(self.client_sock, srv, "C→S (raw)")

        t_s2c.join(timeout=10)
        srv.close()
        self.client_sock.close()
        log.info("Connection from %s:%d closed.", *peer)


# ── Main ───────────────────────────────────────────────────────────────────────

def resolve_group_ids(names_csv: str) -> frozenset[int]:
    ids: set[int] = set()
    for raw in names_csv.split(","):
        name = raw.strip()
        if not name:
            continue
        if name in NAMED_GROUPS:
            gid = NAMED_GROUPS[name]
            log.info("Strip target: %s → 0x%04X", name, gid)
            ids.add(gid)
        else:
            try:
                gid = int(name, 0)
                log.info("Strip target: raw 0x%04X", gid)
                ids.add(gid)
            except ValueError:
                log.warning("Unknown group '%s'; ignored", name)
    return frozenset(ids)


def main() -> None:
    ap = argparse.ArgumentParser(
        description=(
            "Single-session PQC downgrade relay.\n"
            "Rewrites ClientHello supported_groups in a transparent TCP relay.\n"
            "The handshake WILL abort (decrypt_error) — this is expected and\n"
            "demonstrates that a silent downgrade requires two TLS sessions."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--listen-host", default="0.0.0.0")
    ap.add_argument("--listen-port", type=int, default=4433)
    ap.add_argument("--target-host", required=True)
    ap.add_argument("--target-port", type=int, default=4433)
    ap.add_argument(
        "--strip-groups",
        default="X25519MLKEM768,X25519Kyber768Draft00",
        help="Comma-separated group names or hex IDs to strip",
    )
    ap.add_argument("--verbose", "-v", action="store_true")
    args = ap.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    strip_ids = resolve_group_ids(args.strip_groups)
    if not strip_ids:
        log.error("No valid strip targets. Aborting.")
        return

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.listen_host, args.listen_port))
    sock.listen(32)

    log.info("━" * 64)
    log.info("PQC Single-Session Relay (Transcript-Divergence Demo)")
    log.info("  Listen  : %s:%d", args.listen_host, args.listen_port)
    log.info("  Forward : %s:%d", args.target_host, args.target_port)
    log.info("  Stripping: %s",
             ", ".join(GROUP_NAMES.get(g, f"0x{g:04X}") for g in strip_ids))
    log.info("━" * 64)
    log.info("")
    log.info("Scenario: single TCP session, ClientHello rewritten in-flight")
    log.info("  → Server will select X25519 (classical KEM)")
    log.info("  → Client Finished verification will FAIL (transcript mismatch)")
    log.info("  → Connection aborted with decrypt_error alert (fatal)")
    log.info("")

    while True:
        client_sock, _ = sock.accept()
        SingleSessionRelay(
            client_sock,
            args.target_host,
            args.target_port,
            strip_ids,
        ).start()


if __name__ == "__main__":
    main()
