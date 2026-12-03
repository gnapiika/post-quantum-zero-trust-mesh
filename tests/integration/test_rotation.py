"""Test validation, concurrent issuance and live local hybrid credential reload."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import timedelta
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Barrier
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from benchmarks.handshake.tls import HYBRID, listener
from crypto._openssl import require_private_directories, run
from pki.ca.generate import SERVER_NAME, generate
from pki.rotation.issuers import LocalIssuer
from pki.rotation.lab import LabService
from pki.rotation.manage import CredentialError, RotationStore


class RotationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require_private_directories()
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.root = Path(temporary.name)
        cls.authority = cls.root / "authority"
        cls.other_authority = cls.root / "untrusted"
        generate(cls.authority)
        generate(cls.other_authority)
        cls.issuer = LocalIssuer(cls.authority)

    def setUp(self):
        self.store = RotationStore(
            self.root / self._testMethodName, "server", SERVER_NAME, self.authority / "ca.crt",
        )

    def test_due_renewal_generates_a_fresh_key_and_serial(self):
        first = self.store.rotate(self.issuer)
        self.assertIsNone(self.store.rotate(self.issuer))
        window = timedelta(days=10)
        self.assertEqual(self.store.status(window)["status"], "renewal due")
        second = self.store.rotate(self.issuer, renew_before=window)
        self.assertNotEqual(first.serial, second.serial)
        self.assertEqual(self.store.active(), second)
        self.assertEqual(self.store.history()["retired"][0]["serial"], first.serial)
        first_public, second_public = (
            run("pkey", "-in", "server.key", "-pubout", cwd=item.directory).stdout for item in (first, second)
        )
        self.assertNotEqual(first_public, second_public)
        self.assertLess(second.not_before, second.not_after)

    def test_rejects_wrong_trust_chain_and_keeps_existing_generation(self):
        first = self.store.rotate(self.issuer)
        with self.assertRaises(subprocess.CalledProcessError):
            self.store.rotate(LocalIssuer(self.other_authority), force=True)
        self.assertEqual(self.store.active(), first)
        self.assertEqual(list(self.store.directory.glob("generation-*")), [first.directory])

    def test_rejects_certificate_with_wrong_key(self):
        first = self.store.rotate(self.issuer)
        certificate = (self.authority / "server.crt").read_bytes()

        class PreexistingLeaf:
            def sign(self, directory, role, identity):
                return certificate, ()

        with self.assertRaisesRegex(ValueError, "does not match"):
            self.store.rotate(PreexistingLeaf(), force=True)
        self.assertEqual(self.store.active(), first)

    def test_rejects_wrong_identity_from_trusted_issuer(self):
        issuer = self.issuer

        class WrongIdentity:
            def sign(self, directory, role, identity):
                return issuer.sign(directory, role, "incorrect.mesh.test")

        with self.assertRaises(subprocess.CalledProcessError):
            self.store.rotate(WrongIdentity())
        self.assertEqual(self.store.status(timedelta())["status"], "missing")

    def test_expired_credential_cannot_be_used(self):
        credential = self.store.rotate(self.issuer)
        with patch("pki.rotation.manage.utc_now", return_value=credential.not_after):
            self.assertEqual(self.store.status(timedelta())["status"], "invalid")
            with self.assertRaisesRegex(CredentialError, "outside its validity"):
                self.store.active()

    def test_case_independent_serial_revocation_and_recovery(self):
        first = self.store.rotate(self.issuer)
        formatted = ":".join(first.serial[i:i + 2].lower() for i in range(0, len(first.serial), 2))
        self.store.revoke(formatted)
        self.assertEqual(self.store.revoke_all([first.serial]), 0)
        self.assertEqual(self.store.status(timedelta())["status"], "revoked")
        with self.assertRaisesRegex(CredentialError, "revoked"):
            self.store.active()
        self.assertNotEqual(self.store.rotate(self.issuer).serial, first.serial)
        self.assertIn(first.serial, self.store.read()["revoked"])

    def test_concurrent_writers_publish_one_matching_generation(self):
        barrier = Barrier(2, timeout=8)
        issuer = self.issuer

        class ConcurrentIssuer:
            def sign(self, directory, role, identity):
                barrier.wait()
                return issuer.sign(directory, role, identity)

        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda _: self.store.rotate(ConcurrentIssuer(), force=True), range(2)))
        self.assertEqual(results.count(None), 1)
        active = self.store.active()
        self.assertIn(active, results)
        self.assertEqual(list(self.store.directory.glob("generation-*")), [active.directory])

    def test_live_reload_and_revocation_of_an_established_session(self):
        first = self.store.rotate(self.issuer)
        with ExitStack() as stack, listener() as server:
            service = LabService(stack, server, self.store, self.authority)
            with service.connect() as existing:
                self.assertEqual(existing.group.casefold(), HYBRID.casefold())
                self.assertEqual(existing.credential, first)
                existing.request()
                second = self.store.rotate(self.issuer, force=True)
                existing.request()
                self.store.revoke(first.serial)
                with self.assertRaisesRegex(CredentialError, "revoked"):
                    existing.request()
                self.assertEqual(existing.client_wire.fileno(), -1)
                with service.connect() as fresh:
                    self.assertEqual(fresh.credential, second)
                    fresh.request()
                self.store.revoke(second.serial)
                with self.assertRaisesRegex(CredentialError, "revoked"):
                    with service.connect():
                        self.fail("A revoked active credential completed a new session")


if __name__ == "__main__":
    unittest.main()
