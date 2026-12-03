"""Rotate one workload credential with validation and atomic activation."""

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from time import sleep

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from crypto._openssl import require_private_directories, run
from pki.ca.generate import ALGORITHMS, generate_key, validate_dns
from pki.rotation.issuers import LocalIssuer, serial_number, verify_candidate


class CredentialError(RuntimeError):
    pass


def utc_now():
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class Credential:
    directory: Path
    serial: str
    not_before: datetime
    not_after: datetime

    def require_valid(self, revoked, now):
        if self.serial in revoked:
            raise CredentialError(f"Certificate {self.serial} is revoked")
        if not self.not_before <= now < self.not_after:
            raise CredentialError(f"Certificate {self.serial} is outside its validity window")


class RotationStore:
    def __init__(self, directory, role, identity, root_ca):
        if role not in ("client", "server"):
            raise ValueError("Invalid workload certificate role")
        validate_dns(identity)
        require_private_directories()
        self.directory = Path(directory).resolve()
        self.role = role
        self.identity = identity.casefold()
        self.root_ca = Path(root_ca).resolve()
        self.config = {"role": role, "identity": self.identity, "root_ca": str(self.root_ca)}
        self.directory.mkdir(mode=0o700, exist_ok=True)
        if os.name != "nt" and self.directory.stat().st_mode & 0o077:
            raise CredentialError("Use a private rotation directory with mode 0700")

    def read(self):
        try:
            state = json.loads((self.directory / "state.json").read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"config": self.config, "active": None, "revoked": [], "history": []}
        if state["config"] != self.config:
            raise CredentialError("Rotation directory belongs to a different workload or trust configuration")
        return state

    def credential(self, entry):
        if not re.fullmatch(r"generation-[a-z0-9_]{8}", entry["generation"]):
            raise CredentialError("Invalid credential generation in rotation state")
        return Credential(
            self.directory / entry["generation"], entry["serial"],
            datetime.fromisoformat(entry["not_before"]), datetime.fromisoformat(entry["not_after"]),
        )

    def active(self):
        state = self.read()
        if not state["active"]:
            raise CredentialError("There is no active certificate")
        active = self.credential(state["active"])
        active.require_valid(state["revoked"], utc_now())
        return active

    def require_usable(self, credential):
        credential.require_valid(self.read()["revoked"], utc_now())

    def status(self, renew_before):
        state = self.read()
        if not state["active"]:
            return {"status": "missing", "revoked": state["revoked"]}
        credential = self.credential(state["active"])
        now = utc_now()
        remaining = (credential.not_after - now).total_seconds()
        if credential.serial in state["revoked"]:
            status = "revoked"
        elif not credential.not_before <= now < credential.not_after:
            status = "invalid"
        else:
            status = "renewal due" if remaining <= renew_before.total_seconds() else "active"
        return {"status": status, **state["active"], "seconds_remaining": round(remaining, 1)}

    def history(self):
        state = self.read()
        return {"active": state["active"], "retired": state.get("history", []), "revoked": state["revoked"]}

    @contextmanager
    def writer(self):
        path = self.directory / "state.lock"
        with os.fdopen(os.open(path, os.O_RDWR | os.O_CREAT, 0o600), "r+b") as lock:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
            else:
                import fcntl
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            yield

    def publish(self, state):
        # A single same-filesystem replace publishes a matching key, certificate and metadata.
        with tempfile.NamedTemporaryFile(
            dir=self.directory, mode="w", encoding="utf-8", suffix=".tmp", delete=False,
        ) as output:
            temporary = Path(output.name)
        try:
            with temporary.open("w", encoding="utf-8") as output:
                json.dump(state, output, indent=2)
                output.flush()
                os.fsync(output.fileno())
            for attempt in range(16):
                try:
                    os.replace(temporary, self.directory / "state.json")
                    break
                except PermissionError:
                    if os.name != "nt" or attempt == 15:
                        raise
                    sleep(0.01)
        finally:
            temporary.unlink(missing_ok=True)

    def revoke(self, serial):
        self.revoke_all([serial])

    def revoke_all(self, serials):
        revoked = {serial_number(serial) for serial in serials}
        with self.writer():
            state = self.read()
            new = revoked.difference(state["revoked"])
            if new:
                state["revoked"].extend(sorted(new))
                self.publish(state)
        return len(new)

    def rotate(self, issuer, *, algorithm="EC", renew_before=timedelta(days=1), force=False):
        if algorithm not in ALGORITHMS or renew_before < timedelta():
            raise ValueError("Invalid key algorithm or renewal window")
        initial = self.read()["active"]
        if not force and self.status(renew_before)["status"] == "active":
            return None
        directory = Path(tempfile.mkdtemp(prefix="generation-", dir=self.directory))
        published = False
        try:
            generate_key(directory, self.role, algorithm)
            run(
                "req", "-new", "-key", f"{self.role}.key", "-out", "leaf.csr",
                "-subj", f"/CN={self.identity}", "-addext", f"subjectAltName=DNS:{self.identity}",
                cwd=directory,
            )
            leaf, chain = issuer.sign(directory, self.role, self.identity)
            entry = verify_candidate(directory, self.role, self.identity, leaf, chain, self.root_ca)
            entry["generation"] = directory.name
            credential = self.credential(entry)
            (directory / "leaf.csr").unlink()
            with self.writer():
                state = self.read()
                if state["active"] != initial:
                    return None  # A concurrent renewal already published a credential.
                credential.require_valid(state["revoked"], utc_now())
                history = state.setdefault("history", [])
                known = history + ([initial] if initial else [])
                if any(credential.serial == item["serial"] for item in known):
                    raise CredentialError("Issuer reused a certificate serial")
                if initial:
                    history.append(initial)
                state["active"] = entry
                try:
                    self.publish(state)
                finally:
                    published = self.read()["active"] == entry
            return credential
        finally:
            if not published:
                for name in ("leaf.csr", "leaf.ext", "intermediates.pem", "ca.crt",
                             f"{self.role}.key", f"{self.role}.crt"):
                    (directory / name).unlink(missing_ok=True)
                directory.rmdir()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--role", choices=("client", "server"), default="server")
    parser.add_argument("--identity", required=True)
    parser.add_argument("--trust", type=Path, required=True)
    parser.add_argument("--renew-before", type=int, default=86_400, metavar="SECONDS")
    commands = parser.add_subparsers(required=True, dest="command")
    commands.add_parser("status")
    commands.add_parser("history")
    revoke = commands.add_parser("revoke")
    revoke.add_argument("serial")
    sync = commands.add_parser("sync-vault-revocations")
    sync.add_argument("--vault-mount", default="pki")
    for action in ("rotate", "watch"):
        options = commands.add_parser(action)
        issuer = options.add_mutually_exclusive_group(required=True)
        issuer.add_argument("--local-ca", type=Path)
        issuer.add_argument("--vault-role")
        options.add_argument("--vault-mount", default="pki")
        options.add_argument("--vault-ttl", default="168h")
        options.add_argument("--algorithm", choices=ALGORITHMS, default="EC")
        options.add_argument("--days", type=int, default=7)
        if action == "rotate":
            options.add_argument("--force", action="store_true")
        else:
            options.add_argument("--period", type=int, default=300, metavar="SECONDS")
    args = parser.parse_args()
    if args.renew_before < 0 or getattr(args, "period", 1) < 1 or getattr(args, "days", 1) < 1:
        parser.error("Use nonnegative renewal time and positive polling and validity intervals")

    renew_before = timedelta(seconds=args.renew_before)
    try:
        store = RotationStore(args.state, args.role, args.identity, args.trust)
        if args.command == "status":
            status = store.status(renew_before)
            print(json.dumps(status, indent=2))
            return int(status["status"] not in ("active", "renewal due"))
        if args.command == "history":
            print(json.dumps(store.history(), indent=2))
            return 0
        if args.command == "revoke":
            store.revoke(args.serial)
            print("Recorded local revocation")
            return 0
        if args.command == "sync-vault-revocations":
            from pki.rotation.vault_pki import VaultClient
            added = store.revoke_all(VaultClient.from_environment().revoked(args.vault_mount))
            print(f"Imported {added} new Vault revocations")
            return 0

        if args.local_ca:
            issuer = LocalIssuer(args.local_ca.resolve(), args.days)
        else:
            from pki.rotation.vault_pki import VaultIssuer
            issuer = VaultIssuer.from_environment(args.vault_mount, args.vault_role, args.vault_ttl)
        while True:
            try:
                credential = store.rotate(
                    issuer, algorithm=args.algorithm, renew_before=renew_before,
                    force=getattr(args, "force", False),
                )
                if credential or args.command == "rotate":
                    print(json.dumps(store.status(renew_before)), flush=True)
            except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as error:
                print(f"Rotation failed ({type(error).__name__}): {error}", file=sys.stderr, flush=True)
                if args.command == "rotate":
                    return 1
            if args.command == "rotate":
                return 0
            sleep(args.period)
    except (RuntimeError, ValueError, OSError) as error:
        print(f"Rotation command failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
