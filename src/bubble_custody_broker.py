# SPDX-License-Identifier: Apache-2.0
"""bubble_custody_broker.py — narrow software-testable custody broker protocol.

No out-of-process broker or caller authentication ships in v1.0.0. This
module defines the narrow JSON-compatible request/response boundary and a
local in-process adapter so the protocol and policy can be proven without
hardware. Production deployments must run a separately deployed broker that
owns vendor libraries, PINs and sessions (see HSM-CUSTODY-DESIGN.md §4.6).
"""
from __future__ import annotations

import base64
import hashlib
from collections import deque
from typing import Any

import bubble_custody as BC
import bubble_hsm as BH

BROKER_PROTOCOL_VERSION = 1
_MESSAGE_LIMIT = BC.MAX_CUSTODY_MESSAGE_BYTES
_MAX_KEY_ID_LEN = 256
MAX_BROKER_STATEMENTS = 10000


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(value: object, field: str, *, max_len: int | None = None) -> bytes:
    if not isinstance(value, str):
        raise BH.HsmError(f"broker field {field} must be base64 text")
    if max_len is not None and len(value) > ((max_len + 2) // 3) * 4:
        raise BH.HsmError(f"broker field {field} exceeds its size limit")
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except Exception as exc:  # noqa: BLE001
        raise BH.HsmError(f"broker field {field} is not valid base64") from exc
    if base64.b64encode(decoded).decode("ascii") != value:
        raise BH.HsmError(f"broker field {field} is not canonical base64")
    if max_len is not None and len(decoded) > max_len:
        raise BH.HsmError(f"broker field {field} exceeds its size limit")
    return decoded


class CustodyBroker:
    """Adapt one HsmProvider behind a policy-checked JSON request boundary."""

    def __init__(self, provider: BH.HsmProvider, *, rung: str,
                 policy: BC.CustodyPolicy | None = None) -> None:
        if not isinstance(provider, BH.HsmProvider):
            raise TypeError("provider must be an HsmProvider")
        if not isinstance(rung, str) or not rung:
            raise ValueError("rung must be non-empty")
        self._provider = provider
        self._rung = rung
        self._policy = policy or BC.CustodyPolicy()
        # ``rung`` is an operator-declared label; it is not attested by the
        # provider and must not be treated as proof of hardware backing.
        self.statements: deque[BC.CustodyStatement] = deque(
            maxlen=MAX_BROKER_STATEMENTS
        )

    def handle(self, request: object) -> dict[str, Any]:
        if not isinstance(request, dict):
            raise BH.HsmError("broker request must be a dict")
        if type(request.get("protocol_version")) is not int or request.get("protocol_version") != BROKER_PROTOCOL_VERSION:
            raise BH.HsmError("unsupported broker protocol version")
        operation = request.get("operation")
        if operation == "capabilities":
            return {
                "ok": True,
                "protocol_version": BROKER_PROTOCOL_VERSION,
                "capabilities": sorted(self._provider.capabilities()),
            }
        if operation not in {"public_key", "sign"}:
            raise BH.HsmError(f"broker operation {operation!r} is not supported")
        key_id = request.get("key_id")
        algorithm = request.get("algorithm")
        if (not isinstance(key_id, str) or not key_id
                or len(key_id) > _MAX_KEY_ID_LEN):
            raise BH.HsmError("broker key_id must be a bounded non-empty string")
        if not isinstance(algorithm, str) or not algorithm:
            raise BH.HsmError("broker algorithm must be non-empty")
        ref = BC.KeyRef(rung=self._rung, key_id=key_id, algorithm=algorithm)
        if operation == "public_key":
            self._policy.check(ref, operation="public_key")
            info = self._provider.public_key(key_id)
            if info.algorithm != algorithm:
                raise BH.HsmError("broker key algorithm mismatch")
            try:
                BH.load_public_key(info.algorithm, info.public_key)
            except Exception as exc:  # noqa: BLE001
                raise BH.HsmError("broker public key does not match algorithm") from None
            self.statements.append(BC.make_statement(
                self._rung, ref, "public_key", "ok",
            ))
            return {
                "ok": True,
                "protocol_version": BROKER_PROTOCOL_VERSION,
                "algorithm": info.algorithm,
                "public_key": _b64(info.public_key),
            }
        message = _unb64(
            request.get("message"), "message", max_len=_MESSAGE_LIMIT
        )
        self._policy.check(ref, operation="sign", message_len=len(message))
        info = self._provider.public_key(key_id)
        if info.algorithm != algorithm:
            raise BH.HsmError("broker key algorithm mismatch")
        signature = self._provider.sign(key_id, message)
        if not BH.verify_with_public_key(
            info.algorithm, info.public_key, message, signature
        ):
            raise BH.HsmError(
                "broker provider signature did not verify against its public key"
            )
        self.statements.append(BC.make_statement(self._rung, ref, "sign", "ok"))
        return {
            "ok": True,
            "protocol_version": BROKER_PROTOCOL_VERSION,
            "key_id": key_id,
            "algorithm": info.algorithm,
            "message_sha256": hashlib.sha256(message).hexdigest(),
            "signature": _b64(signature),
        }

    def close(self) -> None:
        self._provider.close()


class LocalBrokerClient(BH.HsmProvider):
    """HsmProvider adapter over a CustodyBroker for software tests."""

    def __init__(self, broker: CustodyBroker, *,
                 key_algorithms: dict[str, str] | None = None) -> None:
        if not isinstance(broker, CustodyBroker):
            raise TypeError("broker must be a CustodyBroker")
        self._broker = broker
        self._key_algorithms = dict(key_algorithms or {})

    def _algorithm_for(self, key_id: str) -> str:
        algorithm = self._key_algorithms.get(key_id)
        if not isinstance(algorithm, str) or not algorithm:
            raise BH.HsmError(
                f"broker client has no declared algorithm for key {key_id!r}; "
                "configure key_algorithms on the client"
            )
        return algorithm

    def capabilities(self) -> frozenset[str]:
        response = self._broker.handle({
            "protocol_version": BROKER_PROTOCOL_VERSION,
            "operation": "capabilities",
        })
        return frozenset(response["capabilities"])

    def public_key(self, key_id: str) -> BH.KeyInfo:
        key_id = BH.check_key_id(key_id)
        return self.public_key_for(key_id, self._algorithm_for(key_id))

    def public_key_for(self, key_id: str, algorithm: str) -> BH.KeyInfo:
        key_id = BH.check_key_id(key_id)
        response = self._broker.handle({
            "protocol_version": BROKER_PROTOCOL_VERSION,
            "operation": "public_key",
            "key_id": key_id,
            "algorithm": algorithm,
        })
        decoded = _unb64(response["public_key"], "public_key", max_len=_MESSAGE_LIMIT * 4)
        if response.get("algorithm") != algorithm:
            raise BH.HsmError("broker public_key response algorithm mismatch")
        try:
            BH.load_public_key(response["algorithm"], decoded)
        except Exception:
            raise BH.HsmError("broker public key does not match algorithm") from None
        return BH.KeyInfo(
            key_id=key_id,
            algorithm=response["algorithm"],
            public_key=decoded,
        )

    def sign(self, key_id: str, message: bytes) -> bytes:
        key_id = BH.check_key_id(key_id)
        return self.sign_for(key_id, self._algorithm_for(key_id), message)

    def sign_for(self, key_id: str, algorithm: str, message: bytes) -> bytes:
        key_id = BH.check_key_id(key_id)
        if not isinstance(message, (bytes, bytearray, memoryview)):
            raise TypeError("message must be bytes-like")
        raw = bytes(message)
        response = self._broker.handle({
            "protocol_version": BROKER_PROTOCOL_VERSION,
            "operation": "sign",
            "key_id": key_id,
            "algorithm": algorithm,
            "message": _b64(raw),
        })
        if (response.get("key_id") != key_id
                or response.get("algorithm") != algorithm
                or response.get("message_sha256") != hashlib.sha256(raw).hexdigest()):
            raise BH.HsmError("broker sign response does not match the request")
        signature = _unb64(response["signature"], "signature", max_len=_MESSAGE_LIMIT)
        info = self.public_key_for(key_id, algorithm)
        if not BH.verify_with_public_key(
            algorithm, info.public_key, raw, signature
        ):
            raise BH.HsmError(
                "broker signature did not verify against the returned public key"
            )
        return signature

    def close(self) -> None:
        self._broker.close()
