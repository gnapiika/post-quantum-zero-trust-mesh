"""Generate an isolated lab CA and issue one certificate for each TLS role."""

import argparse
import os
from pathlib import Path
import re
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from crypto._openssl import require_private_directories, run


SERVER_NAME = "server.mesh.test"
CLIENT_NAME = "client.mesh.test"
ALGORITHMS = ("EC", "ML-DSA-65")
DNS_LABEL = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")


def validate_dns(name):
    if len(name) > 253 or not all(DNS_LABEL.fullmatch(label) for label in name.split(".")):
        raise ValueError(f"Invalid DNS identity: {name!r}")


def verify_certificate(directory, role, identity, *, at_time=None):
    if role not in ("client", "server"):
        raise ValueError(f"Unsupported certificate role: {role!r}")
    validate_dns(identity)
    options = ["-attime", int(at_time.timestamp())] if at_time is not None else []
    return run(
        "verify", "-CAfile", "ca.crt", "-no-CApath", "-no-CAstore", "-x509_strict",
        "-check_ss_sig", "-purpose", f"ssl{role}", "-verify_hostname", identity,
        *options, f"{role}.crt", cwd=directory,
    )


def generate(path, algorithm="EC", *, client_name=CLIENT_NAME, server_name=SERVER_NAME):
    if algorithm not in ALGORITHMS:
        raise ValueError(f"Unsupported CA algorithm: {algorithm!r}")
    validate_dns(client_name)
    validate_dns(server_name)
    if client_name.casefold() == server_name.casefold():
        raise ValueError("Client and server identities must be distinct.")

    require_private_directories()
    directory = Path(path).absolute()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    try:
        generate_key(directory, "ca", algorithm)
        run(
            "req", "-new", "-x509", "-key", "ca.key", "-out", "ca.crt",
            "-days", "30", "-subj", "/CN=Mesh Lab CA",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash", cwd=directory,
        )
        run("x509", "-in", "ca.crt", "-checkend", "0", "-noout", cwd=directory)
        for role, identity in (("client", client_name), ("server", server_name)):
            issue_leaf(directory, role, identity, algorithm)
            verify_certificate(directory, role, identity)
            run("x509", "-in", f"{role}.crt", "-checkend", "0", "-noout", cwd=directory)
    except BaseException:
        # Remove only files created by this invocation in the exclusively created directory.
        for name in (
            "ca.key", "ca.crt", "client.key", "client.csr", "client.crt", "client.ext",
            "server.key", "server.csr", "server.crt", "server.ext",
        ):
            (directory / name).unlink(missing_ok=True)
        directory.rmdir()
        raise


def generate_key(directory, name, algorithm):
    options = ["-pkeyopt", "ec_paramgen_curve:P-256"] if algorithm == "EC" else []
    key = f"{name}.key"
    run("genpkey", "-algorithm", algorithm, *options, "-out", key, cwd=directory)
    if os.name != "nt":
        (directory / key).chmod(0o600)


def issue_leaf(directory, role, identity, algorithm):
    if role not in ("client", "server"):
        raise ValueError(f"Unsupported certificate role: {role!r}")
    validate_dns(identity)
    generate_key(directory, role, algorithm)
    run("req", "-new", "-key", f"{role}.key", "-out", f"{role}.csr",
        "-subj", f"/CN={identity}", cwd=directory)
    extension_file = directory / f"{role}.ext"
    extension_file.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid:always\n"
        f"extendedKeyUsage={role}Auth\n"
        f"subjectAltName=DNS:{identity}\n",
        encoding="ascii",
    )
    run(
        "x509", "-req", "-in", f"{role}.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
        "-out", f"{role}.crt", "-days", "7", "-extfile", extension_file.name, cwd=directory,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--algorithm", choices=ALGORITHMS, default="EC")
    parser.add_argument("--client-name", default=CLIENT_NAME)
    parser.add_argument("--server-name", default=SERVER_NAME)
    args = parser.parse_args()
    generate(args.directory, args.algorithm, client_name=args.client_name, server_name=args.server_name)
    print(f"PASS {args.algorithm} CA and verified leaf certificates in {args.directory}")


if __name__ == "__main__":
    main()
