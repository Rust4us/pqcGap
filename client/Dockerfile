# ─────────────────────────────────────────────────────────────────────────────
#  SERVER — OpenSSL s_server with X25519MLKEM768 (PQC hybrid) support
# ─────────────────────────────────────────────────────────────────────────────

# Build the OQS stack first (cached after first run)
# syntax=docker/dockerfile:1
FROM ubuntu:22.04 AS builder

ARG OPENSSL_TAG=openssl-3.3.2
ARG LIBOQS_TAG=0.11.0
ARG OQSPROVIDER_TAG=0.7.0
ARG INSTALL_PREFIX=/opt/oqssa
ARG MAKE_JOBS=4
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update -qq && apt-get install -y --no-install-recommends \
        build-essential cmake ninja-build git wget ca-certificates \
        libssl-dev perl python3 && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build

RUN wget -q "https://github.com/openssl/openssl/releases/download/${OPENSSL_TAG}/${OPENSSL_TAG}.tar.gz" && \
    tar xf "${OPENSSL_TAG}.tar.gz" && \
    cd "${OPENSSL_TAG}" && \
    ./Configure --prefix="${INSTALL_PREFIX}" --openssldir="${INSTALL_PREFIX}/ssl" \
        no-shared "linux-$(uname -m)" && \
    make -j"${MAKE_JOBS}" && make install_sw install_ssldirs && \
    cd /build && rm -rf "${OPENSSL_TAG}"*

RUN git clone --depth 1 --branch "${LIBOQS_TAG}" \
        https://github.com/open-quantum-safe/liboqs.git && \
    cmake -S liboqs -B liboqs/build -GNinja \
        -DCMAKE_INSTALL_PREFIX="${INSTALL_PREFIX}" \
        -DOQS_USE_OPENSSL=ON \
        -DOPENSSL_ROOT_DIR="${INSTALL_PREFIX}" \
        -DCMAKE_BUILD_TYPE=Release && \
    ninja -C liboqs/build && ninja -C liboqs/build install && \
    rm -rf liboqs

RUN git clone --depth 1 --branch "${OQSPROVIDER_TAG}" \
        https://github.com/open-quantum-safe/oqs-provider.git && \
    cmake -S oqs-provider -B oqs-provider/build -GNinja \
        -DOPENSSL_ROOT_DIR="${INSTALL_PREFIX}" \
        -Dliboqs_DIR="${INSTALL_PREFIX}/lib/cmake/liboqs" \
        -DCMAKE_INSTALL_PREFIX="${INSTALL_PREFIX}" \
        -DCMAKE_BUILD_TYPE=Release && \
    ninja -C oqs-provider/build && ninja -C oqs-provider/build install && \
    rm -rf oqs-provider

# ── Runtime ───────────────────────────────────────────────────────────────────
FROM ubuntu:22.04

ARG INSTALL_PREFIX=/opt/oqssa
ENV INSTALL_PREFIX=${INSTALL_PREFIX}
ENV PATH="${INSTALL_PREFIX}/bin:${PATH}"
ENV LD_LIBRARY_PATH="${INSTALL_PREFIX}/lib:${INSTALL_PREFIX}/lib64"

RUN apt-get update -qq && apt-get install -y --no-install-recommends \
        ca-certificates tshark tcpdump netcat-openbsd && \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder ${INSTALL_PREFIX} ${INSTALL_PREFIX}
COPY openssl.cnf /etc/oqssa/openssl.cnf
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 4433
ENTRYPOINT ["/entrypoint.sh"]
