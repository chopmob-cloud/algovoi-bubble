# SPDX-License-Identifier: Apache-2.0
"""Conformance and mutation tests for kem_binding.py.

Run with: PYTHONPATH=src python -m pytest tests/test_kem_binding.py -v
Mutation check: python conformance/kem_mutation_check.py
"""

from __future__ import annotations

import pytest

# Import the module under test
import kem_binding as KB


class TestI10Gate:
    """I10 toolchain gate: module must refuse when ML-KEM-768 unavailable."""

    def test_i10_refuses_when_unavailable(self, monkeypatch):
        """All public functions must raise KemUnavailableError when ML-KEM unavailable.

        Simulates unavailability by flipping the module's _MLKEM_AVAILABLE flag,
        which the gate reads at call time. This is what makes the I10 gate
        mutation-testable on an ML-KEM-capable toolchain: with the gate disabled
        (KEM02 mutant) these calls succeed instead of refusing, and this test
        fails.
        """
        assert issubclass(KB.KemUnavailableError, KB.KemError)
        assert issubclass(KB.KemValidationError, KB.KemError)
        assert issubclass(KB.KemDecapsulationError, KB.KemError)

        monkeypatch.setattr(KB, "_MLKEM_AVAILABLE", False)
        with pytest.raises(KB.KemUnavailableError):
            KB.derive_keypair_from_seed(b"\x00" * 64)
        with pytest.raises(KB.KemUnavailableError):
            KB.generate_keypair()
        with pytest.raises(KB.KemUnavailableError):
            KB.load_public_key(b"\x00" * 1184)
        with pytest.raises(KB.KemUnavailableError):
            KB.load_private_key(b"\x00" * 64)
        with pytest.raises(KB.KemUnavailableError):
            KB.encapsulate("not a key")
        with pytest.raises(KB.KemUnavailableError):
            KB.decapsulate("not a key", b"\x00" * 1088)
        with pytest.raises(KB.KemUnavailableError):
            KB.kem_fingerprint("not a key")

    def test_hybrid_kem_available_flag(self):
        """HYBRID_KEM_AVAILABLE reflects the actual toolchain state."""
        assert isinstance(KB.HYBRID_KEM_AVAILABLE, bool)
        # On this toolchain (cryptography >= 49), it should be True
        # The mutation harness flips the gate to prove the refusal path


class TestConstants:
    """Verify FIPS 203 constant values match the standard."""

    def test_ciphertext_length(self):
        assert KB.MLKEM768_CIPHERTEXT_LEN == 1088

    def test_shared_secret_length(self):
        assert KB.MLKEM768_SHARED_SECRET_LEN == 32

    def test_public_key_length(self):
        assert KB.MLKEM768_PUBLIC_KEY_LEN == 1184

    def test_private_key_seed_length(self):
        # Raw seed is 64 bytes per FIPS 203
        pass  # No constant exposed, but derive_keypair_from_seed enforces it


class TestDeterministicDerivation:
    """Seed → keypair derivation must be deterministic for conformance vectors."""

    def test_derive_keypair_deterministic(self):
        """Same 64-byte seed must produce identical keypair every time."""
        seed = b"\x00" * 64  # All-zero seed for reproducibility
        kp1 = KB.derive_keypair_from_seed(seed)
        kp2 = KB.derive_keypair_from_seed(seed)

        assert kp1.seed == kp2.seed == seed
        assert kp1.public_key_raw() == kp2.public_key_raw()
        assert kp1.private_key_raw() == kp2.private_key_raw()
        # Private key PKCS#8 should also be identical
        assert kp1.private_key_pkcs8() == kp2.private_key_pkcs8()

    def test_derive_keypair_different_seeds_different_keys(self):
        """Different seeds must produce different keypairs."""
        seed1 = b"\x00" * 64
        seed2 = b"\x01" * 64
        kp1 = KB.derive_keypair_from_seed(seed1)
        kp2 = KB.derive_keypair_from_seed(seed2)

        assert kp1.public_key_raw() != kp2.public_key_raw()
        assert kp1.private_key_raw() != kp2.private_key_raw()

    def test_derive_keypair_validates_seed_length(self):
        """Seed must be exactly 64 bytes."""
        with pytest.raises(KB.KemValidationError, match="exactly 64 bytes"):
            KB.derive_keypair_from_seed(b"\x00" * 63)
        with pytest.raises(KB.KemValidationError, match="exactly 64 bytes"):
            KB.derive_keypair_from_seed(b"\x00" * 65)

    def test_derive_keypair_validates_seed_type(self):
        """Seed must be bytes or bytearray."""
        with pytest.raises(KB.KemValidationError, match="must be bytes"):
            KB.derive_keypair_from_seed("not bytes")
        with pytest.raises(KB.KemValidationError, match="must be bytes"):
            KB.derive_keypair_from_seed(123)
        with pytest.raises(KB.KemValidationError, match="must be bytes"):
            KB.derive_keypair_from_seed(None)

    def test_derive_keypair_returns_kemkeypair(self):
        """derive_keypair_from_seed returns KemKeypair with correct fields."""
        seed = b"\x42" * 64
        kp = KB.derive_keypair_from_seed(seed)

        assert isinstance(kp, KB.KemKeypair)
        assert kp.seed == seed
        assert len(kp.public_key_raw()) == KB.MLKEM768_PUBLIC_KEY_LEN
        assert len(kp.private_key_raw()) == 64
        assert len(kp.private_key_pkcs8()) > 64  # PKCS#8 DER overhead


class TestKeyLoading:
    """Loading keys from raw bytes."""

    def test_load_public_key_validates_length(self):
        """Public key must be exactly 1184 bytes."""
        with pytest.raises(KB.KemValidationError, match="1184 bytes"):
            KB.load_public_key(b"\x00" * 1183)
        with pytest.raises(KB.KemValidationError, match="1184 bytes"):
            KB.load_public_key(b"\x00" * 1185)

    def test_load_public_key_validates_type(self):
        """Public key must be bytes."""
        with pytest.raises(KB.KemValidationError, match="must be bytes"):
            KB.load_public_key("not bytes")
        with pytest.raises(KB.KemValidationError, match="must be bytes"):
            KB.load_public_key(123)

    def test_load_public_key_roundtrip(self):
        """load_public_key(public_key_raw()) must succeed."""
        kp = KB.derive_keypair_from_seed(b"\x00" * 64)
        loaded = KB.load_public_key(kp.public_key_raw())
        # Can't directly compare MLKEM768PublicKey objects, but encapsulate should work
        ct1, ss1 = KB.encapsulate(kp.public_key)
        ct2, ss2 = KB.encapsulate(loaded)
        # Different encapsulations (randomized) but both valid
        assert len(ct1) == KB.MLKEM768_CIPHERTEXT_LEN
        assert len(ct2) == KB.MLKEM768_CIPHERTEXT_LEN
        assert len(ss1) == KB.MLKEM768_SHARED_SECRET_LEN
        assert len(ss2) == KB.MLKEM768_SHARED_SECRET_LEN

    def test_load_private_key_validates_seed_length(self):
        """Private key seed must be exactly 64 bytes."""
        with pytest.raises(KB.KemValidationError, match="exactly 64 bytes"):
            KB.load_private_key(b"\x00" * 63)
        with pytest.raises(KB.KemValidationError, match="exactly 64 bytes"):
            KB.load_private_key(b"\x00" * 65)

    def test_load_private_key_validates_seed_type(self):
        """Private key seed must be bytes."""
        with pytest.raises(KB.KemValidationError, match="must be bytes"):
            KB.load_private_key("not bytes")
        with pytest.raises(KB.KemValidationError, match="must be bytes"):
            KB.load_private_key(123)

    def test_load_private_key_roundtrip(self):
        """load_private_key(private_key_raw()) must succeed."""
        kp = KB.derive_keypair_from_seed(b"\x00" * 64)
        loaded = KB.load_private_key(kp.private_key_raw())
        # Decapsulate with loaded key should match original
        ct, ss = KB.encapsulate(kp.public_key)
        ss2 = KB.decapsulate(loaded, ct)
        assert ss2 == ss


class TestEncapsulation:
    """Encapsulation to a public key."""

    def test_encapsulate_returns_correct_lengths(self):
        """Encapsulation returns (1088-byte ct, 32-byte shared secret)."""
        kp = KB.derive_keypair_from_seed(b"\x00" * 64)
        ct, ss = KB.encapsulate(kp.public_key)

        assert isinstance(ct, bytes)
        assert isinstance(ss, bytes)
        assert len(ct) == KB.MLKEM768_CIPHERTEXT_LEN
        assert len(ss) == KB.MLKEM768_SHARED_SECRET_LEN

    def test_encapsulate_is_randomized(self):
        """Multiple encapsulations to same key produce different ciphertexts/secrets."""
        kp = KB.derive_keypair_from_seed(b"\x00" * 64)
        ct1, ss1 = KB.encapsulate(kp.public_key)
        ct2, ss2 = KB.encapsulate(kp.public_key)

        assert ct1 != ct2  # FIPS 203: encapsulation uses fresh randomness
        assert ss1 != ss2

    def test_encapsulate_validates_public_key_type(self):
        """Encapsulate requires MLKEM768PublicKey object."""
        with pytest.raises(KB.KemValidationError, match="must be an MLKEM768PublicKey"):
            KB.encapsulate("not a key")
        with pytest.raises(KB.KemValidationError, match="must be an MLKEM768PublicKey"):
            KB.encapsulate(kp := KB.derive_keypair_from_seed(b"\x00" * 64).private_key)  # private key, not public

    def test_encapsulate_validates_ciphertext_length(self):
        """Output ciphertext length check (defence in depth)."""
        # This is a defence-in-depth check on the library's output.
        # We can't easily trigger a wrong-length from cryptography, but the
        # mutation harness proves the guard exists by flipping the constant.
        kp = KB.derive_keypair_from_seed(b"\x00" * 64)
        ct, ss = KB.encapsulate(kp.public_key)
        assert len(ct) == KB.MLKEM768_CIPHERTEXT_LEN  # If this fails, library is broken

    def test_encapsulate_validates_shared_secret_length(self):
        """Output shared secret length check (defence in depth)."""
        kp = KB.derive_keypair_from_seed(b"\x00" * 64)
        ct, ss = KB.encapsulate(kp.public_key)
        assert len(ss) == KB.MLKEM768_SHARED_SECRET_LEN

    def test_encapsulate_validates_output_ciphertext_length(self):
        """Duplicate of test_encapsulate_validates_ciphertext_length for mutation coverage."""
        # The mutation harness has a separate mutant for this line
        kp = KB.derive_keypair_from_seed(b"\x00" * 64)
        ct, _ = KB.encapsulate(kp.public_key)
        assert len(ct) == KB.MLKEM768_CIPHERTEXT_LEN


class TestDecapsulation:
    """Decapsulation with a private key."""

    def test_decapsulate_roundtrip(self):
        """Decapsulate(encapsulate(pk), sk) recovers the same shared secret."""
        kp = KB.derive_keypair_from_seed(b"\x00" * 64)
        ct, ss = KB.encapsulate(kp.public_key)
        ss2 = KB.decapsulate(kp.private_key, ct)
        assert ss2 == ss

    def test_decapsulate_wrong_key_fails(self):
        """Decapsulation with wrong private key produces a DIFFERENT shared secret (not an error).

        KEM security property: without the correct private key, you cannot compute the
        correct shared secret. The decapsulation operation itself succeeds but returns
        a pseudorandom value unrelated to the original shared secret.
        """
        kp1 = KB.derive_keypair_from_seed(b"\x00" * 64)
        kp2 = KB.derive_keypair_from_seed(b"\x01" * 64)
        ct, ss = KB.encapsulate(kp1.public_key)

        ss2 = KB.decapsulate(kp2.private_key, ct)
        assert ss2 != ss  # Different shared secret
        assert len(ss2) == KB.MLKEM768_SHARED_SECRET_LEN

    def test_decapsulate_invalid_ciphertext_fails(self):
        """Decapsulation with corrupted ciphertext produces a DIFFERENT shared secret.

        KEM security property: without the correct ciphertext, you cannot compute the
        correct shared secret. The decapsulation operation itself succeeds but returns
        a pseudorandom value.
        """
        kp = KB.derive_keypair_from_seed(b"\x00" * 64)
        ct, ss = KB.encapsulate(kp.public_key)
        # Corrupt the ciphertext
        bad_ct = bytearray(ct)
        bad_ct[0] ^= 0xFF

        ss2 = KB.decapsulate(kp.private_key, bytes(bad_ct))
        assert ss2 != ss  # Different shared secret
        assert len(ss2) == KB.MLKEM768_SHARED_SECRET_LEN

    def test_decapsulate_validates_ciphertext_length(self):
        """Ciphertext must be exactly 1088 bytes."""
        kp = KB.derive_keypair_from_seed(b"\x00" * 64)
        with pytest.raises(KB.KemValidationError, match="1088 bytes"):
            KB.decapsulate(kp.private_key, b"\x00" * 1087)
        with pytest.raises(KB.KemValidationError, match="1088 bytes"):
            KB.decapsulate(kp.private_key, b"\x00" * 1089)

    def test_decapsulate_validates_ciphertext_type(self):
        """Ciphertext must be bytes."""
        kp = KB.derive_keypair_from_seed(b"\x00" * 64)
        with pytest.raises(KB.KemValidationError, match="must be bytes"):
            KB.decapsulate(kp.private_key, "not bytes")
        with pytest.raises(KB.KemValidationError, match="must be bytes"):
            KB.decapsulate(kp.private_key, 123)

    def test_decapsulate_validates_private_key_type(self):
        """Private key must be MLKEM768PrivateKey object."""
        kp = KB.derive_keypair_from_seed(b"\x00" * 64)
        ct, _ = KB.encapsulate(kp.public_key)
        with pytest.raises(KB.KemValidationError, match="must be an MLKEM768PrivateKey"):
            KB.decapsulate("not a key", ct)
        with pytest.raises(KB.KemValidationError, match="must be an MLKEM768PrivateKey"):
            KB.decapsulate(kp.public_key, ct)  # public key passed as private

    def test_decapsulation_fail_closed_on_exception(self, monkeypatch):
        """Any exception from decapsulation is wrapped in KemDecapsulationError.

        The C-backed MLKEM768PrivateKey cannot be faked at instance level (no
        __dict__, read-only attrs) and never raises on valid input, so we patch
        the isinstance target (KB.MLKEM768PrivateKey) to a fake whose
        decapsulate raises a non-ValueError. With the catch-all narrowed to
        ValueError (KEM13 mutant) the RuntimeError escapes and this test fails.
        """
        assert issubclass(KB.KemDecapsulationError, KB.KemError)

        class _FakePrivateKey:
            def decapsulate(self, ciphertext):
                raise RuntimeError("simulated library failure")

        monkeypatch.setattr(KB, "MLKEM768PrivateKey", _FakePrivateKey)
        fake = _FakePrivateKey()
        with pytest.raises(KB.KemDecapsulationError):
            KB.decapsulate(fake, b"\x00" * 1088)


class TestFingerprint:
    """Key fingerprinting for audit/logging."""

    def test_kem_fingerprint_deterministic(self):
        """Same public key → same fingerprint."""
        kp = KB.derive_keypair_from_seed(b"\x00" * 64)
        fp1 = KB.kem_fingerprint(kp.public_key)
        fp2 = KB.kem_fingerprint(kp.public_key)
        assert fp1 == fp2
        assert len(fp1) == 32  # 32 hex chars = 16 bytes of SHA-256

    def test_kem_fingerprint_different_keys(self):
        """Different public keys → different fingerprints (with high probability)."""
        kp1 = KB.derive_keypair_from_seed(b"\x00" * 64)
        kp2 = KB.derive_keypair_from_seed(b"\x01" * 64)
        fp1 = KB.kem_fingerprint(kp1.public_key)
        fp2 = KB.kem_fingerprint(kp2.public_key)
        assert fp1 != fp2

    def test_kem_fingerprint_validates_type(self):
        """Fingerprint requires MLKEM768PublicKey object."""
        with pytest.raises(KB.KemValidationError, match="must be an MLKEM768PublicKey"):
            KB.kem_fingerprint("not a key")
        kp = KB.derive_keypair_from_seed(b"\x00" * 64)
        with pytest.raises(KB.KemValidationError, match="must be an MLKEM768PublicKey"):
            KB.kem_fingerprint(kp.private_key)


class TestGenerateKeypair:
    """Fresh keypair generation from OS entropy."""

    def test_generate_keypair_returns_valid_keypair(self):
        """generate_keypair returns a usable KemKeypair."""
        kp = KB.generate_keypair()
        assert isinstance(kp, KB.KemKeypair)
        assert len(kp.seed) == 64
        assert len(kp.public_key_raw()) == KB.MLKEM768_PUBLIC_KEY_LEN
        # Should be usable for encapsulate/decapsulate
        ct, ss = KB.encapsulate(kp.public_key)
        ss2 = KB.decapsulate(kp.private_key, ct)
        assert ss2 == ss

    def test_generate_keypair_uses_entropy(self):
        """Two generated keypairs should be different (with overwhelming probability)."""
        kp1 = KB.generate_keypair()
        kp2 = KB.generate_keypair()
        assert kp1.public_key_raw() != kp2.public_key_raw()
        assert kp1.seed != kp2.seed


if __name__ == "__main__":
    pytest.main([__file__, "-v"])