FROM python:3.12-slim

# Toolchain pinned to the versions recorded in the v0.6.3 clean-room evidence.
RUN pip install --no-cache-dir \
    cryptography==51.0.1 \
    cbor2==6.3.0 \
    pytest==9.2.0 \
    build==1.6.1 \
    setuptools==80.9.0 \
    wheel==0.47.0 \
    python-pkcs11==0.10.1

ARG SOURCE_DATE_EPOCH
ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}
ENV PYTHONDONTWRITEBYTECODE=1

WORKDIR /work
COPY . /work
CMD ["sh", "scripts/gate.sh"]
