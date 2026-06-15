# PQC Single-Session Transcript-Divergence Lab

Companion lab to `pqcGap`. Demonstrates **why** a silent TLS 1.3 PQC downgrade
requires a two-session MITM model — by showing that a single-session in-path
relay, despite successfully rewriting the ClientHello, is **detected and aborted**
by the TLS 1.3 Finished mechanism.

---

## What this lab proves

```
CLIENT                     RELAY (single TCP)            SERVER
  │                             │                           │
  │── ClientHello ─────────────►│                           │
  │   supported_groups:         │── ClientHello ───────────►│
  │   {X25519MLKEM768,          │   supported_groups:       │
  │    X25519, P-256}           │   {X25519, P-256}  ← rewritten
  │                             │                           │
  │                             │◄── ServerHello (X25519) ──│  ← classical KEM selected
  │◄── ServerHello (X25519) ────│                           │
  │                             │◄── Finished (MAC over     │
  │◄── Finished ────────────────│    modified transcript) ──│
  │                             │                           │
  │  [verifies Finished]        │                           │
  │  transcript MISMATCH        │                           │
  │── Alert: decrypt_error ────►│──► Alert ────────────────►│
  │  CONNECTION ABORTED ✗       │                           │
```

**Two things happen simultaneously:**

1. **The KEM downgrade DID occur** — the server selected X25519, not X25519MLKEM768.
   This is visible in the ServerHello frame in Wireshark.

2. **The Finished MAC detected the tampering** — the client's transcript includes
   the original ClientHello; the server's Finished was computed over the modified
   one. The HMAC does not match → `decrypt_error` fatal alert.

**Conclusion:** A *silent* downgrade (where neither endpoint detects anything)
requires the attacker to **terminate both TLS sessions independently** and hold
a certificate trusted by the client. That is the two-session model in `pqcGap`.

---

## Architecture

| Container | IP | Role |
|---|---|---|
| pqc-server | 172.28.0.20 | OpenSSL s_server with OQS provider (X25519MLKEM768 preferred) |
| pqc-relay  | 172.28.0.99 | Single-session transparent relay — rewrites ClientHello in-flight |
| pqc-client | 172.28.0.10 | OpenSSL s_client advertising X25519MLKEM768:X25519:P-256 |

The relay does **not** hold a TLS certificate. It operates at the TCP/record
layer before any cryptographic context exists.

---

## Quick start

```bash
# 1. Build (shared OQS images — first build ~15-20 min)
chmod +x run_lab.sh
./run_lab.sh build

# 2. Start server + relay
./run_lab.sh up

# 3. Run the single-session test
./run_lab.sh run

# 4. Analyse the pcap
./run_lab.sh pcap
```

---

## Expected output

### Relay log (`artifacts/proxy_single.log`)
```
Intercepted ClientHello — rewriting in single TCP stream
NOTE: Finished MAC will FAIL — transcripts will diverge
  ✂  STRIP  X25519MLKEM768 (0x11EC)
  ✔  keep   x25519 (0x001D)
  ✔  keep   secp256r1 (0x0017)
ClientHello rewritten: 1508 bytes → 286 bytes (Δ-1222)
EXPECTED: server will select X25519 (classical downgrade)
EXPECTED: client will abort with decrypt_error alert
```

### Client log (`artifacts/single_session_output.txt`)
```
Server Temp Key           : X25519, 253 bits
Verify return code        : unknown
TLS Alert present         : YES
Transcript error          : YES
openssl exit code         : 1

✅  EXPECTED RESULT
   The server DID select a classical group (X25519),
   confirming the KEM downgrade occurred.
   The Finished MAC verification FAILED, aborting the session.
   This proves: a silent downgrade requires TWO TLS sessions
   and a trusted certificate — not a transparent relay.
```

### Wireshark key frames (`artifacts/pqc_single_session.pcap`)

| Frame | Direction | Type | Notes |
|---|---|---|---|
| 6 | client→relay | ClientHello | supported_groups: {0x11EC, 0x001D, 0x0017}, key_share: X25519MLKEM768 (1216 bytes) |
| 11 | relay→server | ClientHello | supported_groups: {0x001D, 0x0017}, key_share: empty — **rewritten** |
| 13 | server→relay→client | ServerHello | key_share: X25519 — classical KEM selected |
| 15 | server→relay→client | Finished | computed over modified transcript |
| 16 | client→relay | Alert | Level=fatal, Description=decrypt_error (**51**) |

---

## Relation to pqcGap (two-session lab)

| Property | Single-session relay (this lab) | Two-session MITM (pqcGap) |
|---|---|---|
| TCP connections | 1 (transparent relay) | 2 (proxy terminates both) |
| TLS certificate needed | No | Yes (trusted by client) |
| KEM downgrade occurs | ✅ Yes (server selects X25519) | ✅ Yes |
| Detected by Finished | ✅ Yes (decrypt_error) | ❌ No (silent) |
| Connection completes | ❌ Aborted | ✅ Yes |
| Suitable for HNDL | ❌ No | ✅ Yes |

---

## File structure

```
pqcGap_single/
├── docker-compose.yml
├── run_lab.sh
├── README.md
├── artifacts/               ← populated after ./run_lab.sh run
│   ├── server.crt
│   ├── server.log
│   ├── proxy_single.log
│   ├── single_session_output.txt
│   └── pqc_single_session.pcap
├── server/                  ← same Dockerfile as pqcGap
│   ├── Dockerfile
│   ├── openssl.cnf
│   └── entrypoint.sh
├── client/                  ← same Dockerfile as pqcGap
│   ├── Dockerfile
│   ├── openssl.cnf
│   └── entrypoint.sh
└── mitm/
    ├── Dockerfile            ← Python 3 + tshark only (no OQS)
    ├── pqc_single_session_proxy.py
    └── entrypoint.sh
```
