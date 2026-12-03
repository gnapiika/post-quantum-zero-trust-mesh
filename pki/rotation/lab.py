"""Local hybrid mTLS service that reloads validated credentials on new connections."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import socket
from threading import Lock

from benchmarks.handshake.tls import (
    HYBRID, Connection, TLSFailure, handshake, tls_context, transfer,
)
from pki.ca.generate import CLIENT_NAME
from pki.rotation.manage import Credential, CredentialError, RotationStore


@dataclass
class LabSession:
    store: RotationStore
    credential: Credential
    client: Connection
    server: Connection
    client_wire: socket.socket
    server_wire: socket.socket
    group: str

    def request(self):
        try:
            self.store.require_usable(self.credential)
        except (CredentialError, OSError, ValueError):
            self.client_wire.close()
            self.server_wire.close()
            raise
        self.client.send(b"ping")
        transfer(self.client, self.client_wire, self.server, self.server_wire)
        self.server.expect(b"ping")
        self.server.send(b"pong")
        transfer(self.server, self.server_wire, self.client, self.client_wire)
        self.client.expect(b"pong")


class LabService:
    def __init__(self, stack, listener, store, client_pki):
        self.listener = listener
        self.store = store
        self.client_context = tls_context(stack, client_pki, HYBRID)
        self.server_context_stack = ExitStack()
        stack.callback(self.server_context_stack.close)
        self.generation = None
        self.server_context = None
        self.reload_lock = Lock()

    def server_connection(self, stack):
        with self.reload_lock:
            credential = self.store.active()
            if credential.directory != self.generation:
                with ExitStack() as candidate:
                    context = tls_context(candidate, credential.directory, HYBRID, server=True)
                    self.server_context_stack.close()
                    self.server_context_stack.enter_context(candidate.pop_all())
                    self.server_context = context
                    self.generation = credential.directory
            return credential, Connection(stack, self.server_context, CLIENT_NAME, server=True)

    @contextmanager
    def connect(self):
        with ExitStack() as stack:
            credential, server = self.server_connection(stack)
            client = Connection(stack, self.client_context, self.store.identity)
            with socket.socket() as client_wire:
                client_wire.settimeout(3)
                client_wire.connect(self.listener.getsockname())
                server_wire, _ = self.listener.accept()
                with server_wire:
                    server_wire.settimeout(3)
                    handshake(client, client_wire, server, server_wire)
                    group = client.negotiated_group()
                    if any(value.casefold() != HYBRID.casefold() for value in (group, server.negotiated_group())):
                        raise TLSFailure("Rotation lab expected hybrid key establishment at both endpoints")
                    yield LabSession(self.store, credential, client, server, client_wire, server_wire, group)
