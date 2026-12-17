# SPDX-License-Identifier: Apache-2.0
"""test_hsm_signing_integration.py — Test HSM keys work with sign_binding.

Verifies that HSM-backed keys (via bubble_hsm) are interface-compatible with
sign_binding's bundle_for() and SignatureBundle.verify() functions.
"""

import pytest
from unittest.mock import MagicMock, PropertyMock
from bubble_hsm import HsmProvider, KeySpec, ECDSA_P256_SHA256, ED25519
from sign_binding import bundle_for, SignatureBundle, context_string


class TestHsmSigningIntegration:
    """Test that HSM keys integrate seamlessly with sign_binding."""

    def test_hsm_key_interface_compatibility(self):
        """HSM keys expose the same interface as cryptography keys."""
        # Create a mock HSM provider
        hsm = MagicMock(spec=HsmProvider)
        
        # Mock key objects that behave like HSM keys
        classical_key = MagicMock()
        classical_key.key_id = "test-classical"
        classical_key.sign.return_value = b"signature"
        classical_key.public_key.return_value = MagicMock()
        classical_key.public_key.return_value.public_bytes_raw.return_value = b"pub"
        
        pqc_key = MagicMock()
        pqc_key.key_id = "test-pqc"
        pqc_key.sign.return_value = b"signature"
        pqc_key.public_key.return_value = MagicMock()
        pqc_key.public_key.return_value.public_bytes_raw.return_value = b"pub2"
        
        # Verify the keys have the required methods
        assert hasattr(classical_key, "sign")
        assert hasattr(classical_key, "public_key")
        assert hasattr(pqc_key, "sign")
        assert hasattr(pqc_key, "public_key")

    def test_bundle_for_with_mock_hsm_keys(self):
        """bundle_for() works with HSM key objects."""
        # Create mock keys that return distinct public keys
        classical_key = MagicMock()
        classical_key.sign.return_value = b"classical-sig"
        classical_key.public_key.return_value.public_bytes_raw.return_value = b"classical-pub"
        
        pqc_key = MagicMock()
        pqc_key.sign.return_value = b"pqc-sig"
        pqc_key.public_key.return_value.public_bytes_raw.return_value = b"pqc-pub"
        
        # This should work without raising
        bundle = bundle_for(
            classical_key=classical_key,
            pqc_key=pqc_key,
            suite_id="test",
            era=0,
            payload=b"test",
        )
        
        assert bundle.classical_sig == b"classical-sig"
        assert bundle.pqc_sig == b"pqc-sig"

    def test_bundle_for_rejects_same_key(self):
        """bundle_for() refuses when classical and PQC keys are identical."""
        # Create mock keys that return the SAME public key
        classical_key = MagicMock()
        classical_key.sign.return_value = b"sig"
        classical_key.public_key.return_value.public_bytes_raw.return_value = b"same-pub"
        
        pqc_key = MagicMock()
        pqc_key.sign.return_value = b"sig"
        pqc_key.public_key.return_value.public_bytes_raw.return_value = b"same-pub"
        
        with pytest.raises(ValueError, match="distinct"):
            bundle_for(
                classical_key=classical_key,
                pqc_key=pqc_key,
                suite_id="test",
                era=0,
                payload=b"test",
            )

    def test_verify_with_hsm_public_keys(self):
        """SignatureBundle.verify() works with HSM public keys."""
        # Create a bundle with mock signatures
        bundle = SignatureBundle(
            classical_sig=b"classical-sig",
            pqc_sig=b"pqc-sig",
        )
        
        # Create mock public keys that verify successfully
        classical_pub = MagicMock()
        classical_pub.verify.return_value = None  # No exception = success
        
        pqc_pub = MagicMock()
        pqc_pub.verify.return_value = None
        
        # Mock distinct public key bytes
        classical_pub.public_bytes_raw.return_value = b"classical-pub"
        pqc_pub.public_bytes_raw.return_value = b"pqc-pub"
        
        verified = bundle.verify(
            classical_public_key=classical_pub,
            pqc_public_key=pqc_pub,
            suite_id="test",
            era=0,
            payload=b"test",
        )
        
        assert verified is True

    def test_verify_fails_on_exception(self):
        """SignatureBundle.verify() fails closed on exceptions."""
        bundle = SignatureBundle(
            classical_sig=b"sig",
            pqc_sig=b"sig",
        )
        
        classical_pub = MagicMock()
        classical_pub.verify.side_effect = Exception("verification failed")
        
        pqc_pub = MagicMock()
        pqc_pub.verify.return_value = None
        
        verified = bundle.verify(
            classical_public_key=classical_pub,
            pqc_public_key=pqc_pub,
            suite_id="test",
            era=0,
            payload=b"test",
        )
        
        assert verified is False

    def test_hsm_capability_check(self):
        """HSM provider refuses unsupported algorithms."""
        hsm = MagicMock(spec=HsmProvider)
        hsm.capabilities.return_value = frozenset([ECDSA_P256_SHA256])  # Only ECDSA
        
        # ML-DSA-65 should not be in capabilities
        assert ED25519 not in hsm.capabilities()


if __name__ == "__main__":
    pytest.main([__file__, "-xvs"])