# SPDX-License-Identifier: Apache-2.0
import os
import struct
import hmac
import threading
from typing import Any, Dict, List, Tuple

from cryptography.hazmat.primitives import hashes, hmac as crypto_hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import mlkem, x448, mldsa
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PublicKey
from cryptography.hazmat.primitives.asymmetric.x448 import X448PublicKey

SUITE = "sats/1"

# New constant: maximum number of suites a hello may name
MAX_SUITES = 32

class SatsError(Exception):
    """Base class for all SATS errors."""


class DecodeError(SatsError):
    """Raised when envelope or handshake parsing fails."""


class ReplayError(SatsError):
    """Deprecated; not used."""


class DowngradeError(SatsError):
    """Raised when no common suite can be selected."""


class AuthError(SatsError):
    """Raised on authentication failures."""


def lp(data: bytes) -> bytes:
    """Length-prefixed encoding: 4-byte big-endian length + data."""
    return struct.pack(">I", len(data)) + data


def transcript_hash(parts: List[bytes]) -> bytes:
    """SHA‑384 over concatenated length‑prefixed parts."""
    digest = hashes.Hash(hashes.SHA384())
    for p in parts:
        digest.update(lp(p))
    return digest.finalize()


def combine_secrets(ss_classical: bytes, ss_pq: bytes, transcript: bytes, suite: str = SUITE) -> bytes:
    """Derive the master secret from classical and post‑quantum shared secrets."""
    hkdf = HKDF(
        algorithm=hashes.SHA512(),
        length=32,
        salt=transcript,
        info=(suite + " kdf").encode(),
    )
    return hkdf.derive(lp(ss_classical) + lp(ss_pq))


def derive_key(session_key: bytes, label: str, length: int = 32) -> bytes:
    """Expand a session key using HKDF‑Expand."""
    hkdf_expand = HKDFExpand(
        algorithm=hashes.SHA512(),
        length=length,
        info=label.encode(),
    )
    return hkdf_expand.derive(session_key)


def confirm_tag(key: bytes, transcript: bytes) -> bytes:
    """HMAC‑SHA‑384 over transcript using a derived confirm key."""
    confirm_key = derive_key(key, "confirm")
    h = crypto_hmac.HMAC(confirm_key, hashes.SHA384())
    h.update(transcript)
    return h.finalize()


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """AES‑GCM encrypt with a fresh 12‑byte nonce."""
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, plaintext, aad)
    return nonce + ct


def aead_decrypt(key: bytes, blob: bytes, aad: bytes) -> bytes:
    """AES‑GCM decrypt; raises AuthError on failure."""
    if len(blob) < 28:  # 12‑byte nonce + at least 16‑byte tag
        raise DecodeError("Ciphertext too short")
    nonce, ct = blob[:12], blob[12:]
    aesgcm = AESGCM(key)
    try:
        return aesgcm.decrypt(nonce, ct, aad)
    except Exception as e:
        raise AuthError("AEAD authentication failed") from e


class ReplayWindow:
    """Windowed replay protection."""

    def __init__(self, capacity: int = 64):
        self.capacity = capacity
        self.seen = set()
        self.highest = -1
        self._lock = threading.Lock()

    def accept(self, seq: int) -> bool:
        """Return True if seq is fresh and within window, else False.

        A sequence the wire format cannot carry is refused rather than treated as fresh: `seq` is
        encoded as a big-endian u64, so a negative, non-integer or above-u64 value is a caller bug
        that would otherwise enter the window and never collide with anything. The read-modify-write
        is under a lock because "only once" cannot be left to the GIL: two threads that both see a
        fresh sequence before either records it is exactly the replay this object exists to stop.
        """
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0 or seq > 0xFFFFFFFFFFFFFFFF:
            return False
        with self._lock:
            if seq in self.seen:
                return False
            if self.highest - seq >= self.capacity and self.highest != -1:
                return False
            self.seen.add(seq)
            if seq > self.highest:
                self.highest = seq
            # prune old entries to keep set bounded
            if len(self.seen) > self.capacity * 2:
                self.seen = {s for s in self.seen if self.highest - s < self.capacity}
            return True


class IdempotencyStore:
    """In-memory store to guarantee one-time processing."""

    def __init__(self):
        self._store = set()
        self._lock = threading.Lock()

    def check_and_set(self, key: bytes | bytearray | memoryview) -> bool:
        """Return True if key was not present and is now stored.

        Keys are transaction ids off the wire, so bytes only: a `str` would hash differently from the
        same bytes and two forms of one id would both be accepted, which is the failure this object is
        supposed to make impossible. Bytes-like forms (`bytearray`, `memoryview`) are normalised to
        `bytes` before the membership test, so one id has exactly one stored form and every admitted
        type returns a boolean rather than raising on an unhashable key. The check and the insert
        share a lock for the same reason as the replay window - otherwise "once" is a probability,
        not a guarantee.
        """
        if not isinstance(key, (bytes, bytearray, memoryview)):
            raise TypeError(f"idempotency keys are bytes, not {type(key).__name__}")
        key = bytes(key)
        with self._lock:
            if key in self._store:
                return False
            self._store.add(key)
            return True


# Envelope limits
_MAX_PAYLOAD = 1 * 1024 * 1024  # 1 MiB
_MAX_SIG = 8192


def _require_field(fields: Dict[str, Any], name: str) -> Any:
    """Helper to fetch a required field or raise a consistent SatsError."""
    if name not in fields:
        raise DecodeError(f"Missing required field: {name}")
    return fields[name]


def _read_u32(data: bytes, pos: int, what: str) -> int:
    """Read a big‑endian 32‑bit unsigned integer, raising DecodeError on truncation."""
    if pos < 0 or pos + 4 > len(data):
        raise DecodeError(f"Truncated {what}")
    return struct.unpack(">I", data[pos:pos + 4])[0]


def _read_u64(data: bytes, pos: int, what: str) -> int:
    """Read a big‑endian 64‑bit unsigned integer, raising DecodeError on truncation."""
    if pos < 0 or pos + 8 > len(data):
        raise DecodeError(f"Truncated {what}")
    return struct.unpack(">Q", data[pos:pos + 8])[0]


def encode_envelope(fields: Dict[str, Any]) -> bytes:
    """
    Encode an envelope with the exact field order:
    version(1) | lp(suite) | sender(16) | recipient(16) |
    seq(8) | timestamp(8) | txn_id(16) | lp(payload) | lp(sig)
    """
    version = fields.get("version", 1)
    if version != 1:
        raise SatsError("Unsupported version")

    # Required fields
    suite = _require_field(fields, "suite")
    sender = _require_field(fields, "sender")
    recipient = _require_field(fields, "recipient")
    seq = _require_field(fields, "seq")
    timestamp = _require_field(fields, "timestamp")
    txn_id = _require_field(fields, "txn_id")
    payload = _require_field(fields, "payload")
    sig = _require_field(fields, "sig")

    # Type/size validation
    if not (isinstance(sender, bytes) and len(sender) == 16):
        raise SatsError("Invalid sender")
    if not (isinstance(recipient, bytes) and len(recipient) == 16):
        raise SatsError("Invalid recipient")
    if not (isinstance(txn_id, bytes) and len(txn_id) == 16):
        raise SatsError("Invalid txn_id")
    if not isinstance(payload, bytes):
        raise SatsError("Invalid payload")
    if not isinstance(sig, bytes):
        raise SatsError("Invalid signature")

    out = bytearray()
    out.append(version)
    out += lp(suite.encode())
    out += sender
    out += recipient
    out += struct.pack(">Q", seq)
    out += struct.pack(">Q", timestamp)
    out += txn_id
    out += lp(payload)
    out += lp(sig)
    return bytes(out)


def decode_envelope(blob: bytes) -> Dict[str, Any]:
    """Parse an envelope and return a dict with all fields."""
    pos = 0
    if len(blob) < 1:
        raise DecodeError("Missing version")
    version = blob[0]
    pos += 1
    if version != 1:
        raise DecodeError("Unsupported version")

    def read_lp(data: bytes, start: int) -> Tuple[bytes, int]:
        length = _read_u32(data, start, "length prefix")
        end = start + 4 + length
        if end > len(data):
            raise DecodeError("Truncated field")
        return data[start + 4:end], end

    suite_bytes, pos = read_lp(blob, pos)
    try:
        suite = suite_bytes.decode()
    except UnicodeDecodeError as e:
        raise DecodeError("Invalid suite encoding") from e

    if pos + 16 + 16 + 8 + 8 + 16 > len(blob):
        raise DecodeError("Truncated fixed fields")
    sender = blob[pos:pos + 16]
    pos += 16
    recipient = blob[pos:pos + 16]
    pos += 16
    seq = _read_u64(blob, pos, "seq")
    pos += 8
    timestamp = _read_u64(blob, pos, "timestamp")
    pos += 8
    txn_id = blob[pos:pos + 16]
    pos += 16

    payload, pos = read_lp(blob, pos)
    if len(payload) > _MAX_PAYLOAD:
        raise DecodeError("Payload too large")
    sig, pos = read_lp(blob, pos)
    if len(sig) > _MAX_SIG:
        raise DecodeError("Signature too large")

    if pos != len(blob):
        raise DecodeError("Trailing bytes after envelope")

    return {
        "version": version,
        "suite": suite,
        "sender": sender,
        "recipient": recipient,
        "seq": seq,
        "timestamp": timestamp,
        "txn_id": txn_id,
        "payload": payload,
        "sig": sig,
    }


def select_suite(client_suites: List[str], server_suites: List[str]) -> str:
    """Pick the highest‑preference suite supported by both sides."""
    for suite in client_suites:
        if suite in server_suites:
            return suite
    raise DowngradeError("No common suite")


# Helper parsers for handshake messages
def _parse_client_hello(blob: bytes) -> Tuple[List[str], bytes, bytes, bytes]:
    """Return (suites, x448_pub, mlkem_pub, client_nonce)."""
    if not blob.startswith(b"SATS-CH|"):
        raise DecodeError("Invalid client hello tag")
    pos = len(b"SATS-CH|")
    # suites list
    suites_lp_len = _read_u32(blob, pos, "suites length")
    pos += 4
    suites_raw = blob[pos:pos + suites_lp_len]
    pos += suites_lp_len
    try:
        suites = suites_raw.decode().split(",")
    except UnicodeDecodeError as e:
        raise DecodeError("Invalid suites encoding") from e

    # Enforce suite count bound
    if len(suites) > MAX_SUITES:
        raise DecodeError(f"Too many suites offered: {len(suites)} > {MAX_SUITES}")

    # x448 public (56 bytes)
    if pos + 56 > len(blob):
        raise DecodeError("Truncated x448 public")
    x448_pub = blob[pos:pos + 56]
    pos += 56
    # mlkem public (1568 bytes)
    if pos + 1568 > len(blob):
        raise DecodeError("Truncated mlkem public")
    mlkem_pub = blob[pos:pos + 1568]
    pos += 1568
    # client nonce (32 bytes)
    if pos + 32 != len(blob):
        raise DecodeError("Invalid client nonce length")
    client_nonce = blob[pos:]
    return suites, x448_pub, mlkem_pub, client_nonce


def _parse_server_hello(blob: bytes) -> Tuple[str, bytes, bytes, bytes, bytes]:
    """Return (suite, x448_pub, mlkem_ct, server_nonce, confirm)."""
    if not blob.startswith(b"SATS-SH|"):
        raise DecodeError("Invalid server hello tag")
    pos = len(b"SATS-SH|")
    # suite
    suite_lp_len = _read_u32(blob, pos, "suite length")
    pos += 4
    suite_bytes = blob[pos:pos + suite_lp_len]
    pos += suite_lp_len
    try:
        suite = suite_bytes.decode()
    except UnicodeDecodeError as e:
        raise DecodeError("Invalid suite encoding") from e
    # x448 public (56)
    if pos + 56 > len(blob):
        raise DecodeError("Truncated x448 public")
    x448_pub = blob[pos:pos + 56]
    pos += 56
    # mlkem ciphertext (lp)
    ct_len = _read_u32(blob, pos, "mlkem ciphertext length")
    pos += 4
    mlkem_ct = blob[pos:pos + ct_len]
    pos += ct_len
    # server nonce (32)
    if pos + 32 > len(blob):
        raise DecodeError("Truncated server nonce")
    server_nonce = blob[pos:pos + 32]
    pos += 32
    # confirm (48)
    if pos + 48 != len(blob):
        raise DecodeError("Invalid confirm length")
    confirm = blob[pos:]
    return suite, x448_pub, mlkem_ct, server_nonce, confirm


def client_hello(suites: List[str]) -> Tuple[Dict[str, Any], bytes]:
    """Generate a client hello and return state + blob."""
    # Enforce suite count bound before any expensive work
    if len(suites) > MAX_SUITES:
        raise DecodeError(f"Too many suites offered: {len(suites)} > {MAX_SUITES}")

    # Generate long‑term keys
    x448_priv = x448.X448PrivateKey.generate()
    mlkem_priv = mlkem.MLKEM1024PrivateKey.generate()
    x448_pub_raw = x448_priv.public_key().public_bytes_raw()
    mlkem_pub_raw = mlkem_priv.public_key().public_bytes_raw()
    client_nonce = os.urandom(32)

    # Encode
    suite_bytes = ",".join(suites).encode()
    blob = b"SATS-CH|" + lp(suite_bytes) + x448_pub_raw + mlkem_pub_raw + client_nonce

    state = {
        "x448_priv": x448_priv,
        "mlkem_priv": mlkem_priv,
        "client_nonce": client_nonce,
        "offered_suites": suites,
        "ch_blob": blob,
    }
    return state, blob


def server_hello(ch_blob: bytes, supported: List[str]) -> Tuple[Dict[str, Any], bytes]:
    """Process client hello, generate server hello and state."""
    client_suites, client_x448_raw, client_mlkem_raw, client_nonce = _parse_client_hello(ch_blob)
    suite = select_suite(client_suites, supported)

    # Server long‑term keys
    server_x448_priv = x448.X448PrivateKey.generate()
    server_mlkem_priv = mlkem.MLKEM1024PrivateKey.generate()

    # Compute shared secrets
    try:
        client_x448_pub = X448PublicKey.from_public_bytes(client_x448_raw)
    except Exception as e:
        raise DecodeError("Invalid client x448 public key") from e

    try:
        client_mlkem_pub = MLKEM1024PublicKey.from_public_bytes(client_mlkem_raw)
    except Exception as e:
        raise DecodeError("Invalid client mlkem public key") from e

    x448_ss = server_x448_priv.exchange(client_x448_pub)

    mlkem_ss, mlkem_ct = client_mlkem_pub.encapsulate()  # (shared, ciphertext)

    server_x448_pub_raw = server_x448_priv.public_key().public_bytes_raw()
    server_nonce = os.urandom(32)

    # Build server_hello without confirm first
    sh_without_confirm = (
        b"SATS-SH|"
        + lp(suite.encode())
        + server_x448_pub_raw
        + lp(mlkem_ct)
        + server_nonce
    )
    transcript = transcript_hash([ch_blob, sh_without_confirm])
    master = combine_secrets(x448_ss, mlkem_ss, transcript)

    confirm = confirm_tag(master, transcript)

    sh_blob = sh_without_confirm + confirm

    state = {
        "x448_priv": server_x448_priv,
        "mlkem_priv": server_mlkem_priv,
        "client_x448_raw": client_x448_raw,
        "client_mlkem_raw": client_mlkem_raw,
        "client_nonce": client_nonce,
        "suite": suite,
        "master": master,
        "transcript": transcript,
        "ch_blob": ch_blob,
        "sh_blob_without_confirm": sh_without_confirm,
        "sh_blob": sh_blob,
    }
    return state, sh_blob


def client_finish(state: Dict[str, Any], sh_blob: bytes) -> Tuple[Dict[str, Any], bytes]:
    """Process server hello, verify confirm, and produce client finish."""
    # Parse server hello
    suite, server_x448_raw, mlkem_ct, server_nonce, confirm = _parse_server_hello(sh_blob)

    # Verify suite matches offer
    if suite not in state["offered_suites"]:
        raise DowngradeError("Server chose suite not offered")

    # Re‑compute transcript (without confirm)
    sh_without_confirm = sh_blob[:-48]  # strip confirm
    transcript = transcript_hash([state["ch_blob"], sh_without_confirm])

    # Compute shared secrets
    try:
        server_x448_pub = X448PublicKey.from_public_bytes(server_x448_raw)
    except Exception as e:
        raise DecodeError("Invalid server x448 public key") from e

    x448_ss = state["x448_priv"].exchange(server_x448_pub)

    try:
        mlkem_ss = state["mlkem_priv"].decapsulate(mlkem_ct)
    except Exception as e:
        raise DecodeError("Invalid mlkem ciphertext") from e

    master = combine_secrets(x448_ss, mlkem_ss, transcript)

    # Verify server confirm
    expected_confirm = confirm_tag(master, transcript)
    if not hmac.compare_digest(expected_confirm, confirm):
        raise AuthError("Server confirm tag mismatch")

    # Derive directional keys
    tx_key = derive_key(master, "c2s")
    rx_key = derive_key(master, "s2c")

    # Build client finish
    fin_confirm = confirm_tag(master, transcript + b"fin")
    fin_blob = b"SATS-FIN|" + fin_confirm

    client_state = {
        "suite": suite,
        "tx": tx_key,
        "rx": rx_key,
        "transcript": transcript,
    }
    return client_state, fin_blob


def server_finish(state: Dict[str, Any], fin_blob: bytes) -> Dict[str, Any]:
    """Process client finish, verify confirm, and return server session state."""
    if not fin_blob.startswith(b"SATS-FIN|"):
        raise DecodeError("Invalid finish tag")
    client_confirm = fin_blob[len(b"SATS-FIN|") :]
    if len(client_confirm) != 48:
        raise DecodeError("Invalid finish confirm length")

    # Re‑compute transcript (same as server stored)
    transcript = state["transcript"]
    master = state["master"]

    expected = confirm_tag(master, transcript + b"fin")
    if not hmac.compare_digest(expected, client_confirm):
        raise AuthError("Client confirm tag mismatch")

    # Derive directional keys (server's tx is s2c)
    tx_key = derive_key(master, "s2c")
    rx_key = derive_key(master, "c2s")

    return {
        "suite": state["suite"],
        "tx": tx_key,
        "rx": rx_key,
        "transcript": transcript,
    }


def sign_transaction(private_key: mldsa.MLDSA87PrivateKey, fields: Dict[str, Any]) -> bytes:
    """Sign the canonical envelope (with empty signature field)."""
    canonical_fields = dict(fields)
    canonical_fields["sig"] = b""
    data = encode_envelope(canonical_fields)
    return private_key.sign(data)


def verify_transaction(public_key: mldsa.MLDSA87PublicKey, fields: Dict[str, Any], sig: bytes) -> None:
    """Verify a transaction signature; raises AuthError on failure."""
    canonical_fields = dict(fields)
    canonical_fields["sig"] = b""
    data = encode_envelope(canonical_fields)
    try:
        public_key.verify(sig, data)
    except Exception as e:
        raise AuthError("Signature verification failed") from e
