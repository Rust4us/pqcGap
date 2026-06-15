# ─────────────────────────────────────────────────────────────────────────────
#  MITM — single-session transparent relay
#  Pure Python stdlib, tshark for packet capture.
#  Shares the same base image as server/client (Ubuntu 22.04).
# ─────────────────────────────────────────────────────────────────────────────
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends \
        python3 tshark && \
    rm -rf /var/lib/apt/lists/*

COPY pqc_single_session_proxy.py /mitm/pqc_single_session_proxy.py
COPY entrypoint.sh                /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 4433
ENTRYPOINT ["/entrypoint.sh"]
