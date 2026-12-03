"""Sign locally generated CSRs and validate the returned X.509 material."""

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import re

from crypto._openssl import run


CERT_PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*")


def pem_certificate(data):
    if not CERT_PEM.fullmatch(data):
        raise ValueError("Expected exactly one PEM certificate from the issuer")
    return data.rstrip() + b"\n"


def serial_number(value):
    digits = value.replace(":", "")
    if not re.fullmatch(r"[a-fA-F0-9]{1,40}", digits) or int(digits, 16) < 1:
        raise ValueError("Invalid X.509 serial number")
    return format(int(digits, 16), "X")


@dataclass(frozen=True)
class LocalIssuer:
    authority: Path
    days: int = 7

    def sign(self, directory, role, identity):
        extensions = directory / "leaf.ext"
        extensions.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "subjectKeyIdentifier=hash\n"
            "authorityKeyIdentifier=keyid:always\n"
            f"extendedKeyUsage={role}Auth\n"
            f"subjectAltName=DNS:{identity}\n",
            encoding="ascii",
        )
        try:
            result = run(
                "x509", "-req", "-in", "leaf.csr",
                "-CA", self.authority / "ca.crt", "-CAkey", self.authority / "ca.key",
                "-days", self.days, "-extfile", extensions.name, cwd=directory,
            )
            return result.stdout, ()
        finally:
            extensions.unlink()


def inspect_certificate(directory, role):
    output = run(
        "x509", "-in", f"{role}.crt", "-noout", "-serial", "-startdate", "-enddate",
        "-dateopt", "iso_8601", cwd=directory,
    ).stdout.decode("ascii").splitlines()
    fields = dict(line.split("=", 1) for line in output)
    return {
        "serial": serial_number(fields["serial"]),
        "not_before": datetime.fromisoformat(fields["notBefore"].replace("Z", "+00:00")).isoformat(),
        "not_after": datetime.fromisoformat(fields["notAfter"].replace("Z", "+00:00")).isoformat(),
    }


def verify_candidate(directory, role, identity, leaf, chain, trusted_root):
    leaf = pem_certificate(leaf)
    ca = pem_certificate(trusted_root.read_bytes())
    intermediates = tuple(dict.fromkeys(pem_certificate(cert) for cert in chain))
    intermediates = b"".join(cert for cert in intermediates if cert != ca)
    (directory / "ca.crt").write_bytes(ca)
    (directory / f"{role}.crt").write_bytes(leaf + intermediates)

    # Verify the leaf against the configured trust anchor and use any returned issuers as untrusted.
    if intermediates:
        (directory / "intermediates.pem").write_bytes(intermediates)
    try:
        run(
            "verify", "-x509_strict", "-no-CApath", "-no-CAstore", "-CAfile", "ca.crt",
            "-purpose", f"ssl{role}", "-verify_hostname", identity,
            *(("-untrusted", "intermediates.pem") if intermediates else ()),
            f"{role}.crt", cwd=directory,
        )
    finally:
        (directory / "intermediates.pem").unlink(missing_ok=True)

    certificate_args = ("x509", "-in", f"{role}.crt", "-noout")
    usages = run(
        *certificate_args, "-ext", "subjectAltName,extendedKeyUsage,basicConstraints,keyUsage", cwd=directory,
    ).stdout.decode("ascii").splitlines()
    extensions = {
        line.strip().split(":")[0]: usages[index + 1].strip() for index, line in enumerate(usages[:-1])
        if line.startswith("X509v3 ")
    }
    if extensions.get("X509v3 Subject Alternative Name", "").casefold() != f"DNS:{identity}".casefold():
        raise ValueError("Issued certificate must contain exactly the configured DNS SAN")
    expected_eku = f"TLS Web {role.capitalize()} Authentication"
    if (extensions.get("X509v3 Extended Key Usage") != expected_eku
            or extensions.get("X509v3 Basic Constraints") != "CA:FALSE"
            or "Digital Signature" not in extensions.get("X509v3 Key Usage", "").split(", ")):
        raise ValueError("Issued certificate does not have the expected leaf role and key usages")
    public_key = run("pkey", "-in", f"{role}.key", "-pubout", cwd=directory).stdout
    if public_key != run(*certificate_args, "-pubkey", cwd=directory).stdout:
        raise ValueError("Issued certificate does not match the freshly generated private key")
    return inspect_certificate(directory, role)
