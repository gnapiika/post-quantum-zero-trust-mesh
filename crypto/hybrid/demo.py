"""Verify local primitives and derive a session key without exposing key material."""

import ctypes as ct
import hmac
from pathlib import Path
import sys
import tempfile

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from crypto._openssl import bind, libraries, require_private_directories, run


def verify_x25519(directory):
    for name in ("alice", "bob"):
        run("genpkey", "-algorithm", "X25519", "-out", f"{name}.key", cwd=directory)
        run("pkey", "-in", f"{name}.key", "-pubout", "-out", f"{name}.pub", cwd=directory)

    alice = run(
        "pkeyutl", "-derive", "-inkey", "alice.key", "-peerkey", "bob.pub", cwd=directory,
    ).stdout
    bob = run(
        "pkeyutl", "-derive", "-inkey", "bob.key", "-peerkey", "alice.pub", cwd=directory,
    ).stdout
    check_secrets(alice, bob, "X25519")
    return alice, bob


def verify_ml_kem(directory):
    run("genpkey", "-algorithm", "ML-KEM-768", "-out", "kem.key", cwd=directory)
    run("pkey", "-in", "kem.key", "-pubout", "-out", "kem.pub", cwd=directory)
    run(
        "pkeyutl", "-encap", "-pubin", "-inkey", "kem.pub", "-out", "ciphertext",
        "-secret", "encapsulated-secret", cwd=directory,
    )
    secret_path = directory / "encapsulated-secret"
    try:
        sender = secret_path.read_bytes()
    finally:
        secret_path.unlink()
    recipient = run(
        "pkeyutl", "-decap", "-inkey", "kem.key", "-in", "ciphertext", cwd=directory,
    ).stdout
    check_secrets(sender, recipient, "ML-KEM-768")
    return sender, recipient


def check_secrets(first, second, algorithm):
    if len(first) != 32 or len(second) != 32 or not hmac.compare_digest(first, second):
        raise RuntimeError(f"{algorithm} shared-secret verification failed")


def derive_session_key(classical_secret, pq_secret):
    """Use OpenSSL RFC 5869 HKDF-SHA256 on the two fixed-length secret inputs."""
    if len(classical_secret) != 32 or len(pq_secret) != 32:
        raise ValueError("The X25519 and ML-KEM-768 inputs must each be 32 bytes.")

    crypto, _, _ = libraries()
    pointer = ct.c_void_p
    integer = ct.c_int
    binary = ct.c_char_p
    nid = bind(crypto, "OBJ_sn2nid", integer, binary)(b"HKDF")
    context = bind(crypto, "EVP_PKEY_CTX_new_id", pointer, integer, pointer)(nid, None)
    if not context:
        raise RuntimeError("Could not allocate an OpenSSL HKDF context")
    try:
        def require(name, argument_types=(), values=()):
            if bind(crypto, name, integer, pointer, *argument_types)(context, *values) <= 0:
                raise RuntimeError(f"OpenSSL HKDF operation failed: {name}")

        digest = bind(crypto, "EVP_sha256", pointer)()
        require("EVP_PKEY_derive_init")
        require("EVP_PKEY_CTX_set_hkdf_md", (pointer,), (digest,))
        require("EVP_PKEY_CTX_set1_hkdf_salt", (binary, integer), (bytes(32), 32))
        require("EVP_PKEY_CTX_set1_hkdf_key", (binary, integer), (classical_secret + pq_secret, 64))
        label = b"mesh-demo-v1"
        require("EVP_PKEY_CTX_add1_hkdf_info", (binary, integer), (label, len(label)))
        output = ct.create_string_buffer(32)
        length = ct.c_size_t(len(output))
        require("EVP_PKEY_derive", (pointer, ct.POINTER(ct.c_size_t)), (output, ct.byref(length)))
        if length.value != 32:
            raise RuntimeError("OpenSSL HKDF returned an unexpected key length")
        return output.raw
    finally:
        bind(crypto, "EVP_PKEY_CTX_free", None, pointer)(context)


def demo():
    require_private_directories()
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        alice, bob = verify_x25519(directory)
        sender, recipient = verify_ml_kem(directory)
        check_secrets(
            derive_session_key(alice, sender), derive_session_key(bob, recipient), "hybrid HKDF-SHA256",
        )
    print("PASS X25519, ML-KEM-768 and laboratory hybrid HKDF-SHA256")


if __name__ == "__main__":
    demo()
