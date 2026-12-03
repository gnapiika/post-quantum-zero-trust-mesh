"""Request Vault PKI signatures without sending the workload private key."""

from dataclasses import dataclass
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import re
import ssl
from urllib.parse import urlsplit


class VaultError(RuntimeError):
    pass


def request_json(address, context, method, path, payload=None, *, token=None, namespace=None):
    """Verify the Vault hostname and never forward a token across redirects."""
    parsed = urlsplit(address)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise ValueError("Vault address must be an HTTPS origin without credentials or a path")
    if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
        raise ValueError("Vault HTTPS must verify the hostname and certificate")
    headers = {"Content-Type": "application/json"}
    if token:
        if not token.isascii() or any(not 32 < ord(char) < 127 for char in token):
            raise ValueError("Invalid Vault token format")
        headers["X-Vault-Token"] = token
    if namespace:
        headers["X-Vault-Namespace"] = namespace

    connection = HTTPSConnection(parsed.hostname, parsed.port, context=context, timeout=5)
    try:
        connection.request(method, "/v1/" + path, json.dumps(payload) if payload is not None else None, headers)
        with connection.getresponse() as response:
            status = response.status
            if status not in (200, 204) and not (method == "LIST" and status == 404):
                # Vault response bodies can contain configuration details or credentials.
                raise VaultError(f"Vault rejected the request (HTTP {response.status})")
            data = response.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            raise VaultError("Vault response exceeded the size limit")
        parsed_data = json.loads(data) if data else {}
        if status == 404:
            if parsed_data != {"errors": []}:
                raise VaultError("Vault revocation list endpoint was not found")
            return {"data": {"keys": []}}
        return parsed_data
    except (OSError, json.JSONDecodeError) as error:
        raise VaultError("Vault HTTPS connection or response failed") from error
    finally:
        connection.close()


@dataclass(frozen=True)
class VaultClient:
    address: str
    ca: Path
    token_file: Path | None = None
    namespace: str | None = None

    @classmethod
    def from_environment(cls):
        address = os.environ.get("VAULT_ADDR")
        ca = os.environ.get("VAULT_CACERT")
        if not address or not ca:
            raise ValueError("Set VAULT_ADDR and VAULT_CACERT for verified Vault HTTPS")
        token_file = os.environ.get("VAULT_TOKEN_FILE")
        return cls(address, Path(ca), Path(token_file) if token_file else None,
                   os.environ.get("VAULT_NAMESPACE"))

    def request(self, method, path, payload=None):
        token = (self.token_file.read_text(encoding="ascii").strip() if self.token_file else
                 os.environ.get("VAULT_TOKEN"))
        if not token:
            raise VaultError("Supply a short-lived signer token via VAULT_TOKEN_FILE or VAULT_TOKEN")
        context = ssl.create_default_context(cafile=str(self.ca))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        return request_json(
            self.address, context, method, path, payload, token=token, namespace=self.namespace,
        )

    def revoked(self, mount):
        verify_path(mount)
        try:
            serials = self.request("LIST", f"{mount}/certs/revoked")["data"]["keys"]
            if not isinstance(serials, list) or not all(isinstance(item, str) for item in serials):
                raise TypeError("invalid revocation list type")
            return serials
        except (KeyError, TypeError) as error:
            raise VaultError("Vault gave an invalid revocation list") from error


def verify_path(*segments):
    if not all(re.fullmatch(r"[a-zA-Z0-9_-]+", part) for segment in segments for part in segment.split("/")):
        raise ValueError("Invalid Vault PKI mount or signing role")


@dataclass(frozen=True)
class VaultIssuer:
    client: VaultClient
    mount: str
    role: str
    ttl: str

    @classmethod
    def from_environment(cls, mount, role, ttl):
        return cls(VaultClient.from_environment(), mount, role, ttl)

    def sign(self, directory, role, identity):
        verify_path(self.mount, self.role)
        if "/" in self.role:
            raise ValueError("Vault signing role must be one path segment")
        result = self.client.request(
            "POST", f"{self.mount}/sign/{self.role}",
            {"csr": (directory / "leaf.csr").read_text(encoding="ascii"),
             "common_name": identity, "ttl": self.ttl, "format": "pem"},
        )
        try:
            data = result["data"]
            chain = data.get("ca_chain") or [data["issuing_ca"]]
            if not isinstance(chain, list):
                raise TypeError("invalid chain type")
            return data["certificate"].encode("ascii"), tuple(cert.encode("ascii") for cert in chain)
        except (AttributeError, KeyError, TypeError, UnicodeError) as error:
            raise VaultError("Vault response lacked a valid certificate and issuer chain") from error
