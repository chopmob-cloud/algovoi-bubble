# liboqs is built from source in a builder stage so the gate image can run the
# FALCON01 mutant instead of reporting it unproven. The tag and commit are pinned.
FROM python:3.12-slim AS liboqs

ARG LIBOQS_TAG=0.17.0
ARG LIBOQS_COMMIT=53cad902c0e2b9104de2497c0cf2c86d1f6a2b83

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates cmake git libssl-dev ninja-build build-essential \
 && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 --branch ${LIBOQS_TAG} \
      https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs \
 && test "$(git -C /tmp/liboqs rev-parse HEAD)" = "${LIBOQS_COMMIT}" \
 && cmake -GNinja -S /tmp/liboqs -B /tmp/liboqs/build \
      -DCMAKE_INSTALL_PREFIX=/opt/liboqs \
      -DCMAKE_BUILD_TYPE=Release \
      -DOQS_USE_OPENSSL=ON \
      -DBUILD_SHARED_LIBS=ON \
      -DOQS_BUILD_ONLY_LIB=ON \
 && cmake --build /tmp/liboqs/build --target install \
 && rm -rf /tmp/liboqs

FROM python:3.12-slim

COPY --from=liboqs /opt/liboqs /opt/liboqs
ENV OQS_INSTALL_PATH=/opt/liboqs
ENV LD_LIBRARY_PATH=/opt/liboqs/lib

# Toolchain pinned to the versions recorded in the v0.6.3 clean-room evidence.
RUN pip install --no-cache-dir \
    cryptography==51.0.1 \
    cbor2==6.3.0 \
    pytest==9.2.0 \
    build==1.6.1 \
    setuptools==80.9.0 \
    wheel==0.47.0 \
    python-pkcs11==0.10.1 \
    liboqs-python==0.17.0

ARG SOURCE_DATE_EPOCH
ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}
ENV PYTHONDONTWRITEBYTECODE=1

WORKDIR /work
COPY . /work
CMD ["sh", "scripts/gate.sh"]
