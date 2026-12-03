"""Locate the lab's OpenSSL executable and native libraries."""

import ctypes as ct
import ctypes.util
from functools import lru_cache
import os
from pathlib import Path
import shutil
import subprocess
import sys


@lru_cache
def executable():
    override = os.environ.get("OPENSSL")
    if override:
        path = shutil.which(override)
        if not path:
            raise RuntimeError(f"OPENSSL executable not found: {override}")
        return str(Path(path).resolve())
    if os.name == "nt":
        git_openssl = (
            Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
            / "Git" / "mingw64" / "bin" / "openssl.exe"
        )
        if git_openssl.is_file() and not shutil.which("openssl"):
            return str(git_openssl)
    path = shutil.which("openssl")
    if not path:
        raise RuntimeError("OpenSSL 3.5+ is required. Set OPENSSL to its executable.")
    return str(Path(path).resolve())


def run(*args, cwd=None, check=True):
    return subprocess.run(
        [executable(), *map(str, args)], cwd=cwd, check=check,
        capture_output=True, timeout=15,
    )


def require_private_directories():
    if os.name == "nt" and sys.version_info < (3, 13):
        raise RuntimeError("Python 3.13+ on Windows is required for private directory ACLs.")


def bind(library, name, returns, *arguments):
    function = getattr(library, name)
    function.restype = returns
    function.argtypes = arguments
    return function


@lru_cache
def libraries():
    """Use one OpenSSL installation for certificate generation and TLS."""
    bin_dir = Path(executable()).parent
    override = os.environ.get("OPENSSL_LIB_DIR")
    try:
        if os.name == "nt":
            directory = Path(override).resolve() if override else bin_dir
            with os.add_dll_directory(str(directory)):
                crypto = ct.CDLL(str(directory / "libcrypto-3-x64.dll"))
                tls = ct.CDLL(str(directory / "libssl-3-x64.dll"))
        else:
            suffix = ".3.dylib" if sys.platform == "darwin" else ".so.3"
            candidates = [Path(override).resolve()] if override else [
                bin_dir.parent / "lib64", bin_dir.parent / "lib",
            ]
            for directory in candidates:
                if all((directory / f"lib{name}{suffix}").is_file() for name in ("crypto", "ssl")):
                    crypto = ct.CDLL(str(directory / f"libcrypto{suffix}"))
                    tls = ct.CDLL(str(directory / f"libssl{suffix}"))
                    break
            else:
                if override:
                    raise RuntimeError(f"OpenSSL shared libraries not found in {override}")
                crypto = ct.CDLL(ctypes.util.find_library("crypto") or f"libcrypto{suffix}")
                tls = ct.CDLL(ctypes.util.find_library("ssl") or f"libssl{suffix}")
    except OSError as error:
        raise RuntimeError(
            "Cannot load OpenSSL shared libraries. Set OPENSSL_LIB_DIR to the matching library directory."
        ) from error

    version = bind(crypto, "OpenSSL_version", ct.c_char_p, ct.c_int)(0).decode("ascii")
    version_number = bind(crypto, "OpenSSL_version_num", ct.c_ulong)()
    cli_version = run("version").stdout.decode("ascii").strip()
    if version_number < 0x30500000 or f"(Library: {version})" not in cli_version:
        raise RuntimeError(f"Need matching OpenSSL 3.5+ CLI and libraries. Found {cli_version} / {version}.")
    return crypto, tls, version
