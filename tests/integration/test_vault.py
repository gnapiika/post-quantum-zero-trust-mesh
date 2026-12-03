"""Exercise Vault PKI over verified HTTPS against a disposable loopback server."""

from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
from time import monotonic, sleep
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from benchmarks.handshake.tls import HYBRID, listener
from crypto._openssl import require_private_directories, run
from pki.ca.generate import CLIENT_NAME, SERVER_NAME
from pki.rotation.lab import LabService
from pki.rotation.manage import CredentialError, RotationStore
from pki.rotation.vault_pki import VaultClient, VaultError, VaultIssuer, request_json


class VaultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        local_vault = Path(__file__).resolve().parents[2] / ".lab-tools" / "vault.exe"
        vault = shutil.which(os.environ.get("MEMBER2_VAULT_BIN", "vault"))
        if not vault and "MEMBER2_VAULT_BIN" not in os.environ:
            try:
                if local_vault.is_file():
                    vault = str(local_vault)
            except PermissionError:
                pass
        if not vault and "MEMBER2_VAULT_BIN" in os.environ:
            raise RuntimeError("MEMBER2_VAULT_BIN points to an unavailable executable")
        if not vault:
            raise unittest.SkipTest("Vault binary unavailable; set MEMBER2_VAULT_BIN for the disposable lab")
        require_private_directories()
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.root = Path(temporary.name)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        cls.address = f"https://127.0.0.1:{port}"
        token = secrets.token_urlsafe(32)
        environment = {key: value for key, value in os.environ.items() if not key.startswith("VAULT_")}
        environment["VAULT_DEV_ROOT_TOKEN_ID"] = token
        process = subprocess.Popen(
            [vault, "server", "-dev-tls", "-dev-no-store-token", f"-dev-listen-address=127.0.0.1:{port}",
             f"-dev-tls-cert-dir={cls.root}"],
            env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

        def stop():
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)

        cls.addClassCleanup(stop)
        cls.ca = cls.root / "vault-ca.pem"
        deadline = monotonic() + 20
        while monotonic() < deadline and process.poll() is None:
            if cls.ca.is_file():
                try:
                    context = ssl.create_default_context(cafile=str(cls.ca))
                    request_json(cls.address, context, "GET", "sys/health")
                    break
                except (OSError, VaultError):
                    pass
            sleep(0.1)
        else:
            raise RuntimeError(f"Disposable Vault TLS listener failed to become healthy (exit {process.poll()})")

        def admin(method, path, payload=None):
            return request_json(cls.address, context, method, path, payload, token=token)

        cls.admin = staticmethod(admin)
        for mount, key_type, options in (("ecdsa", "ec", {"key_bits": 256}),
                                         ("mldsa", "ml-dsa", {"parameter_set": "ml-dsa-65"})):
            admin("POST", f"sys/mounts/{mount}", {"type": "pki", "config": {"max_lease_ttl": 86400}})
            issued = admin("POST", f"{mount}/root/generate/internal", {
                "common_name": f"Member 2 {mount} lab root", "key_type": key_type, "ttl": "23h", **options,
            })
            (cls.root / f"{mount}.crt").write_text(issued["data"]["certificate"], encoding="ascii")
            for role, identity in (("server", SERVER_NAME), ("client", CLIENT_NAME)):
                admin("POST", f"{mount}/roles/{role}", {
                    "allowed_domains": [identity], "allow_bare_domains": True, "allow_subdomains": False,
                    "allow_localhost": False, "allow_ip_sans": False, "enforce_hostnames": True,
                    "client_flag": role == "client", "server_flag": role == "server", "key_type": key_type,
                    "key_usage": ["DigitalSignature"], "max_ttl": "30m",
                    "basic_constraints_valid_for_non_ca": True, **options,
                })

        admin("PUT", "sys/policies/acl/mesh-signer", {"policy": "\n".join(
            f'path "{mount}/sign/{role}" {{ capabilities = ["update"] }}'
            for mount in ("ecdsa", "mldsa") for role in ("client", "server")
        )})
        admin("PUT", "sys/policies/acl/mesh-revocations", {"policy":
              'path "ecdsa/certs/revoked" { capabilities = ["list"] }'})
        for name in ("mesh-signer", "mesh-revocations"):
            response = admin("POST", "auth/token/create", {
                "policies": [name], "no_default_policy": True, "ttl": "10m",
            })
            (cls.root / name).write_text(response["auth"]["client_token"], encoding="ascii")
        cls.client = VaultClient(cls.address, cls.ca, cls.root / "mesh-signer")

    def store(self, name, mount):
        return RotationStore(self.root / name, "server", SERVER_NAME, self.root / f"{mount}.crt")

    def test_vault_signs_ec_and_mldsa_csrs_and_both_support_hybrid_mtls(self):
        for mount, algorithm, signature in (("ecdsa", "EC", b"ecdsa-with-SHA256"),
                                             ("mldsa", "ML-DSA-65", b"ML-DSA-65")):
            with self.subTest(algorithm=algorithm):
                store = self.store(f"rotation-{mount}", mount)
                issuer = VaultIssuer(self.client, mount, "server", "20m")
                first = store.rotate(issuer, algorithm=algorithm)
                second = store.rotate(issuer, algorithm=algorithm, force=True)
                self.assertNotEqual(first.serial, second.serial)
                result = run("x509", "-in", "server.crt", "-noout", "-text", cwd=second.directory)
                self.assertIn(b"Signature Algorithm: " + signature, result.stdout)
                client_store = RotationStore(
                    self.root / f"client-{mount}", "client", CLIENT_NAME, self.root / f"{mount}.crt",
                )
                client = client_store.rotate(VaultIssuer(self.client, mount, "client", "20m"), algorithm=algorithm)
                with ExitStack() as stack, listener() as server:
                    service = LabService(stack, server, store, client.directory)
                    with service.connect() as session:
                        self.assertEqual(session.group.casefold(), HYBRID.casefold())
                        self.assertEqual(session.credential, second)
                        session.request()

    def test_vault_denies_signing_with_wrong_policy_or_server_trust(self):
        store = self.store("rejections", "ecdsa")
        issuer = VaultIssuer(self.client, "ecdsa", "unapproved", "20m")
        with self.assertRaisesRegex(VaultError, "HTTP 403"):
            store.rotate(issuer)
        issuer = VaultIssuer(replace(self.client, ca=self.root / "ecdsa.crt"), "ecdsa", "server", "20m")
        with self.assertRaisesRegex(VaultError, "HTTPS connection"):
            store.rotate(issuer)
        self.assertEqual(list(store.directory.glob("generation-*")), [])

    def test_vault_revocation_feed_blocks_active_local_credential(self):
        store = self.store("revoked", "ecdsa")
        issuer = VaultIssuer(self.client, "ecdsa", "server", "20m")
        credential = store.rotate(issuer)
        serial = credential.serial
        serial = serial.zfill(len(serial) + len(serial) % 2)
        vault_serial = ":".join(serial[index:index + 2].lower() for index in range(0, len(serial), 2))
        monitor = replace(self.client, token_file=self.root / "mesh-revocations")
        self.assertNotIn(vault_serial, monitor.revoked("ecdsa"))
        self.admin("POST", "ecdsa/revoke", {"serial_number": vault_serial})
        self.assertEqual(store.revoke_all(monitor.revoked("ecdsa")), 1)
        with self.assertRaisesRegex(CredentialError, "revoked"):
            store.active()


if __name__ == "__main__":
    unittest.main()
