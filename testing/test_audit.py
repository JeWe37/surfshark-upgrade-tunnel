"""Tests of research evidence handling; these are not tunnel security tests."""
import base64
import os
from pathlib import Path
import unittest

import audit


ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {
    "x86_64_sha256": "dfe2cd69f4cc4ee3629d28133c39848f02a74db11e94319b453f36d6e1044d63",
    "kem_wrapper_address": "0x10104c880",
    "kem_interface_slot": "0x101a510e0",
    "kem_target_address": "0x10104c220",
    "kem_target": "github.com/cloudflare/circl/kem/kyber/kyber768.(*scheme).GenerateKeyPair",
    "mldsa_verifier_address": "0x100fbc760",
    "candidate_root_der_sha256": "34cf5b8b771034268ac3a6592e4b0b496f174155cfd2d5f30abc7c7f0b8f93e9",
    "candidate_root_self_signature_valid": True,
    "candidate_root_provenance_authenticated": False
}


class EvidenceTests(unittest.TestCase):
    def test_candidate_root_fingerprint(self):
        candidate = (ROOT / "surfshark-root.pem").read_bytes()
        evidence = EXPECTED
        self.assertEqual(audit.fingerprint(candidate), evidence["candidate_root_der_sha256"])
        self.assertFalse(evidence["candidate_root_provenance_authenticated"])

    def test_real_mldsa_root_signature_and_corruption(self):
        candidate = (ROOT / "surfshark-root.pem").read_bytes()
        self.assertTrue(audit.self_signature(candidate))
        der = bytearray(base64.b64decode(b"".join(candidate.splitlines()[1:-1])))
        der[-1] ^= 1  # Change the ML-DSA signature, leaving the TBS intact.
        encoded = base64.b64encode(der)
        modified = b"-----BEGIN CERTIFICATE-----\n" + b"\n".join(
            encoded[i:i + 64] for i in range(0, len(encoded), 64)
        ) + b"\n-----END CERTIFICATE-----\n"
        self.assertFalse(audit.self_signature(modified))

    def test_non_package_rejected(self):
        with self.assertRaises(ValueError):
            audit.inspect_macos(b"not a Mach-O package")

    @unittest.skipUnless(os.environ.get("SURFSHARK_AUDIT_MAC_FILE"), "optional official binary fixture")
    def test_official_package_dispatch(self):
        result, candidate = audit.inspect_macos(Path(os.environ["SURFSHARK_AUDIT_MAC_FILE"]).read_bytes())
        self.assertEqual(result, EXPECTED)
        self.assertEqual(candidate.strip(), (ROOT / "surfshark-root.pem").read_bytes().strip())


if __name__ == "__main__":
    unittest.main()
