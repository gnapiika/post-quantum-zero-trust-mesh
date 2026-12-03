"""Week 1 primitives and PKI, plus local Week 2 TLS 1.3 verification."""

from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import hmac
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from benchmarks.handshake.run import measure
from benchmarks.handshake.tls import CLASSICAL, HYBRID, TLSFailure, exchange, listener, tls_context
from crypto._openssl import require_private_directories, run
from crypto.hybrid.demo import derive_session_key, verify_ml_kem, verify_x25519
from pki.ca.generate import CLIENT_NAME, SERVER_NAME, generate, verify_certificate


class PrimitiveTests(unittest.TestCase):
    def setUp(self):
        require_private_directories()
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def test_x25519_exchange(self):
        alice, bob = verify_x25519(self.directory)
        self.assertTrue(len(alice) == 32 and hmac.compare_digest(alice, bob))

    def test_x25519_rejects_low_order_peer(self):
        verify_x25519(self.directory)
        # X25519 SubjectPublicKeyInfo with the all-zero, low-order public value.
        public_key = bytes.fromhex("302a300506032b656e032100") + bytes(32)
        (self.directory / "low-order.der").write_bytes(public_key)
        result = run(
            "pkeyutl", "-derive", "-inkey", "alice.key", "-peerkey", "low-order.der",
            "-peerform", "DER", cwd=self.directory, check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"failed during derivation", result.stderr.lower())

    def test_ml_kem_exchange(self):
        sender, recipient = verify_ml_kem(self.directory)
        self.assertTrue(len(sender) == 32 and hmac.compare_digest(sender, recipient))

    def test_ml_kem_rejects_truncated_and_changed_ciphertext(self):
        sender, _ = verify_ml_kem(self.directory)
        ciphertext = bytearray((self.directory / "ciphertext").read_bytes())
        self.assertEqual(len(ciphertext), 1088)
        (self.directory / "truncated").write_bytes(ciphertext[:-1])
        arguments = ("pkeyutl", "-decap", "-inkey", "kem.key", "-in")
        rejected = run(*arguments, "truncated", cwd=self.directory, check=False)
        self.assertNotEqual(rejected.returncode, 0)
        ciphertext[0] ^= 1
        (self.directory / "changed").write_bytes(ciphertext)
        implicit_rejection = run(*arguments, "changed", cwd=self.directory).stdout
        self.assertEqual(len(implicit_rejection), 32)
        self.assertFalse(hmac.compare_digest(sender, implicit_rejection))

    def test_hybrid_key_agreement_depends_on_both_inputs(self):
        alice, bob = verify_x25519(self.directory)
        sender, recipient = verify_ml_kem(self.directory)
        key = derive_session_key(alice, sender)
        self.assertTrue(len(key) == 32 and hmac.compare_digest(key, derive_session_key(bob, recipient)))
        for other_key in (
            derive_session_key(bytes([alice[0] ^ 1]) + alice[1:], sender),
            derive_session_key(alice, bytes([sender[0] ^ 1]) + sender[1:]),
        ):
            self.assertFalse(hmac.compare_digest(key, other_key))
        with self.assertRaises(ValueError):
            derive_session_key(alice[:-1], sender)


class PKIFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require_private_directories()
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.directory = Path(temporary.name)
        cls.ec, cls.pq, cls.other = (cls.directory / name for name in ("ec", "pq", "other"))
        generate(cls.ec)
        generate(cls.pq, "ML-DSA-65")
        generate(cls.other)


class PKITests(PKIFixture):
    def test_issued_certs_have_expected_signatures_and_roles(self):
        for directory, signature in ((self.ec, b"ecdsa-with-SHA256"), (self.pq, b"ML-DSA-65")):
            ca = run("x509", "-in", "ca.crt", "-text", "-noout", cwd=directory).stdout
            self.assertIn(b"CA:TRUE, pathlen:0", ca)
            self.assertIn(b"Certificate Sign", ca)
            for role, identity in (("server", SERVER_NAME), ("client", CLIENT_NAME)):
                with self.subTest(algorithm=signature, role=role):
                    verify_certificate(directory, role, identity)
                    run("req", "-in", f"{role}.csr", "-verify", "-noout", cwd=directory)
                    leaf = run("x509", "-in", f"{role}.crt", "-text", "-noout", cwd=directory).stdout
                    self.assertIn(b"Signature Algorithm: " + signature, leaf)
                    self.assertIn(b"CA:FALSE", leaf)
                    self.assertIn(b"Digital Signature", leaf)
                    self.assertIn(b"DNS:" + identity.encode("ascii"), leaf)

    def test_expired_leaf_is_rejected(self):
        future = datetime.now(timezone.utc) + timedelta(days=8)
        with self.assertRaises(subprocess.CalledProcessError) as raised:
            verify_certificate(self.ec, "server", SERVER_NAME, at_time=future)
        self.assertIn(b"certificate has expired", raised.exception.stderr.lower())

    def test_ca_is_never_overwritten(self):
        original = (self.ec / "ca.crt").read_bytes()
        with self.assertRaises(FileExistsError):
            generate(self.ec)
        self.assertEqual((self.ec / "ca.crt").read_bytes(), original)

    def test_invalid_identity_is_rejected_before_writing(self):
        target = self.directory / "invalid"
        with self.assertRaises(ValueError):
            generate(target, server_name="*.mesh.test")
        self.assertFalse(target.exists())

    @unittest.skipIf(os.name == "nt", "POSIX mode check; Windows uses a private directory DACL")
    def test_private_key_modes(self):
        self.assertEqual(stat.S_IMODE(self.ec.stat().st_mode), 0o700)
        for role in ("ca", "server", "client"):
            self.assertEqual(stat.S_IMODE((self.ec / f"{role}.key").stat().st_mode), 0o600)


class MutualTLSTests(PKIFixture):
    def connect(self, *, group=HYBRID, client_group=None, server_pki=None, client_pki=None,
                client_trust=None, server_trust=None, certificate=True, **peer_names):
        with ExitStack() as stack, listener() as server:
            client = tls_context(
                stack, client_pki or self.ec, client_group or group,
                certificate=certificate, trust=client_trust or self.ec,
            )
            server_context = tls_context(
                stack, server_pki or self.ec, group, server=True, trust=server_trust or self.ec,
            )
            return exchange(stack, server, client, server_context, group, **peer_names)

    def test_classical_mtls(self):
        result = measure(self.ec, CLASSICAL, 2)
        self.assertEqual(result["failures"], 0, result["measurements"])

    def test_hybrid_mtls(self):
        result = measure(self.ec, HYBRID, 2)
        self.assertEqual(result["failures"], 0, result["measurements"])

    def test_hybrid_mtls_with_ml_dsa_authentication(self):
        self.connect(
            server_pki=self.pq, client_pki=self.pq, client_trust=self.pq, server_trust=self.pq,
        )

    def test_missing_client_certificate(self):
        for group in (CLASSICAL, HYBRID):
            with self.subTest(group=group), self.assertRaisesRegex(TLSFailure, "peer did not return a certificate"):
                self.connect(group=group, certificate=False)

    def test_untrusted_certificate_on_either_side(self):
        for group in (CLASSICAL, HYBRID):
            for role in ("client_pki", "server_pki"):
                with self.subTest(group=group, role=role), self.assertRaisesRegex(
                    TLSFailure, "certificate verify failed",
                ):
                    self.connect(group=group, **{role: self.other})

    def test_wrong_dns_identity_on_either_side(self):
        for group in (CLASSICAL, HYBRID):
            for role in ("client_name", "server_name"):
                with self.subTest(group=group, role=role), self.assertRaisesRegex(
                    TLSFailure, "hostname mismatch",
                ):
                    self.connect(group=group, **{role: "wrong.mesh.test"})

    def test_hybrid_rejects_classical_fallback_and_other_incompatible_group(self):
        for server_group, client_group in ((HYBRID, CLASSICAL), (HYBRID, "P-384"), (CLASSICAL, HYBRID)):
            with self.subTest(server_group=server_group, client_group=client_group), self.assertRaisesRegex(
                TLSFailure, "no shared groups|no suitable key share",
            ):
                self.connect(group=server_group, client_group=client_group)


if __name__ == "__main__":
    unittest.main()
