"""Minimal OpenSSL bindings for the two endpoints of the local TLS lab."""

from contextlib import contextmanager
import ctypes as ct
from functools import lru_cache
import os
import socket
from time import perf_counter_ns, process_time_ns

from crypto._openssl import bind, libraries
from pki.ca.generate import CLIENT_NAME, SERVER_NAME


CLASSICAL = "X25519"
HYBRID = "X25519MLKEM768"
TLS1_3_VERSION = 0x0304
SSL_CTRL_SET_SESS_CACHE_MODE = 44
SSL_CTRL_SET_TLSEXT_HOSTNAME = 55
SSL_CTRL_SET_GROUPS_LIST = 92
SSL_CTRL_SET_MIN_PROTO_VERSION = 123
SSL_CTRL_SET_MAX_PROTO_VERSION = 124
SSL_VERIFY_PEER = 1
SSL_VERIFY_FAIL_IF_NO_PEER_CERT = 2
SSL_ERROR_WANT_READ = 2
SSL_OP_NO_CERTIFICATE_COMPRESSION = (1 << 32) | (1 << 33)
NO_WILDCARDS_OR_COMMON_NAME = 0x2 | 0x20
X509_V_FLAG_X509_STRICT = 0x20
SSL_FILETYPE_PEM = 1


class TLSFailure(RuntimeError):
    """OpenSSL rejected the connection or its security checks failed."""


class OpenSSL:
    def __init__(self):
        crypto, tls, self.version = libraries()
        ptr = ct.c_void_p
        integer = ct.c_int
        string = ct.c_char_p
        size = ct.c_size_t
        long = ct.c_long
        ulong = ct.c_ulong
        signatures = (
            (tls, "TLS_method", ptr),
            (tls, "SSL_CTX_new", ptr, ptr),
            (tls, "SSL_CTX_free", None, ptr),
            (tls, "SSL_CTX_ctrl", long, ptr, integer, long, ptr),
            (tls, "SSL_CTX_get0_param", ptr, ptr),
            (tls, "SSL_CTX_set_options", ct.c_uint64, ptr, ct.c_uint64),
            (tls, "SSL_CTX_set_verify", None, ptr, integer, ptr),
            (tls, "SSL_CTX_set_num_tickets", integer, ptr, size),
            (tls, "SSL_CTX_load_verify_locations", integer, ptr, string, string),
            (tls, "SSL_CTX_use_certificate_chain_file", integer, ptr, string),
            (tls, "SSL_CTX_use_PrivateKey_file", integer, ptr, string, integer),
            (tls, "SSL_CTX_check_private_key", integer, ptr),
            (tls, "SSL_new", ptr, ptr),
            (tls, "SSL_free", None, ptr),
            (tls, "SSL_ctrl", long, ptr, integer, long, ptr),
            (tls, "SSL_set_bio", None, ptr, ptr, ptr),
            (tls, "SSL_set_connect_state", None, ptr),
            (tls, "SSL_set_accept_state", None, ptr),
            (tls, "SSL_set_hostflags", None, ptr, ct.c_uint),
            (tls, "SSL_set1_host", integer, ptr, string),
            (tls, "SSL_do_handshake", integer, ptr),
            (tls, "SSL_get_error", integer, ptr, integer),
            (tls, "SSL_get_verify_result", long, ptr),
            (tls, "SSL_get0_group_name", string, ptr),
            (tls, "SSL_version", integer, ptr),
            (tls, "SSL_session_reused", integer, ptr),
            (tls, "SSL_write", integer, ptr, string, integer),
            (tls, "SSL_read", integer, ptr, ptr, integer),
            (crypto, "BIO_s_mem", ptr),
            (crypto, "BIO_new", ptr, ptr),
            (crypto, "BIO_free", integer, ptr),
            (crypto, "BIO_ctrl_pending", size, ptr),
            (crypto, "BIO_write", integer, ptr, string, integer),
            (crypto, "BIO_read", integer, ptr, ptr, integer),
            (crypto, "ERR_clear_error", None),
            (crypto, "ERR_peek_last_error", ulong),
            (crypto, "ERR_error_string_n", None, ulong, ptr, size),
            (crypto, "X509_VERIFY_PARAM_set_flags", integer, ptr, ulong),
            (crypto, "X509_verify_cert_error_string", string, long),
        )
        for library, name, returns, *arguments in signatures:
            setattr(self, name, bind(library, name, returns, *arguments))

    def error(self, operation, ssl=None):
        message = ct.create_string_buffer(256)
        code = self.ERR_peek_last_error()
        if code:
            self.ERR_error_string_n(code, message, len(message))
        details = message.value.decode("ascii") if code else "OpenSSL returned no error detail"
        if ssl:
            result = self.SSL_get_verify_result(ssl)
            if result:
                details += f" ({self.X509_verify_cert_error_string(result).decode('ascii')})"
        return TLSFailure(f"{operation}: {details}")

    def require(self, function, *arguments):
        self.ERR_clear_error()
        result = getattr(self, function)(*arguments)
        if not result or result < 0:
            raise self.error(function)
        return result


@lru_cache
def openssl():
    return OpenSSL()


def tls_context(stack, pki, group, *, server=False, certificate=True, trust=None):
    ssl = openssl()
    context = ssl.require("SSL_CTX_new", ssl.TLS_method())
    stack.callback(ssl.SSL_CTX_free, context)
    for control in (SSL_CTRL_SET_MIN_PROTO_VERSION, SSL_CTRL_SET_MAX_PROTO_VERSION):
        ssl.require("SSL_CTX_ctrl", context, control, TLS1_3_VERSION, None)
    ssl.require("SSL_CTX_ctrl", context, SSL_CTRL_SET_GROUPS_LIST, 0, group.encode("ascii"))
    ssl.SSL_CTX_ctrl(context, SSL_CTRL_SET_SESS_CACHE_MODE, 0, None)
    ssl.SSL_CTX_set_options(context, SSL_OP_NO_CERTIFICATE_COMPRESSION)
    ssl.require("SSL_CTX_set_num_tickets", context, 0)
    flags = SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT if server else SSL_VERIFY_PEER
    ssl.SSL_CTX_set_verify(context, flags, None)
    ssl.require("X509_VERIFY_PARAM_set_flags", ssl.SSL_CTX_get0_param(context), X509_V_FLAG_X509_STRICT)
    ssl.require("SSL_CTX_load_verify_locations", context, os.fsencode((trust or pki) / "ca.crt"), None)
    if certificate:
        role = "server" if server else "client"
        ssl.require("SSL_CTX_use_certificate_chain_file", context, os.fsencode(pki / f"{role}.crt"))
        ssl.require(
            "SSL_CTX_use_PrivateKey_file", context, os.fsencode(pki / f"{role}.key"), SSL_FILETYPE_PEM,
        )
        ssl.require("SSL_CTX_check_private_key", context)
    return context


class Connection:
    def __init__(self, stack, context, peer_name, *, server=False):
        self.api = openssl()
        ssl = self.api
        self.handle = ssl.require("SSL_new", context)
        stack.callback(ssl.SSL_free, self.handle)
        self.incoming = ssl.require("BIO_new", ssl.BIO_s_mem())
        try:
            self.outgoing = ssl.require("BIO_new", ssl.BIO_s_mem())
        except TLSFailure:
            ssl.BIO_free(self.incoming)
            raise
        ssl.SSL_set_bio(self.handle, self.incoming, self.outgoing)
        if server:
            ssl.SSL_set_accept_state(self.handle)
        else:
            ssl.SSL_set_connect_state(self.handle)
            ssl.require("SSL_ctrl", self.handle, SSL_CTRL_SET_TLSEXT_HOSTNAME, 0, peer_name.encode("ascii"))
        ssl.SSL_set_hostflags(self.handle, NO_WILDCARDS_OR_COMMON_NAME)
        ssl.require("SSL_set1_host", self.handle, peer_name.encode("ascii"))

    def advance_handshake(self):
        self.api.ERR_clear_error()
        result = self.api.SSL_do_handshake(self.handle)
        if result == 1:
            return True
        if self.api.SSL_get_error(self.handle, result) == SSL_ERROR_WANT_READ:
            return False
        raise self.api.error("TLS handshake", self.handle)

    def negotiated_group(self):
        group = self.api.SSL_get0_group_name(self.handle)
        if (
            not group or self.api.SSL_version(self.handle) != TLS1_3_VERSION
            or self.api.SSL_session_reused(self.handle) or self.api.SSL_get_verify_result(self.handle)
        ):
            raise TLSFailure("Expected a fresh, verified TLS 1.3 session with a negotiated group")
        return group.decode("ascii")

    def send(self, payload):
        self.api.ERR_clear_error()
        if self.api.SSL_write(self.handle, payload, len(payload)) != len(payload):
            raise self.api.error("TLS application write", self.handle)

    def expect(self, payload):
        received = ct.create_string_buffer(len(payload))
        self.api.ERR_clear_error()
        length = self.api.SSL_read(self.handle, received, len(received))
        if length <= 0:
            raise self.api.error("TLS application read", self.handle)
        if received.raw[:length] != payload:
            raise TLSFailure("Unexpected application payload")


def transfer(sender, outgoing, receiver, incoming):
    """Move one pending OpenSSL flight over TCP and count its TLS record bytes."""
    ssl = sender.api
    length = ssl.BIO_ctrl_pending(sender.outgoing)
    remaining = length
    while remaining:
        chunk = ct.create_string_buffer(min(remaining, 16_384))
        count = ssl.require("BIO_read", sender.outgoing, chunk, len(chunk))
        remaining -= count
        outgoing.sendall(chunk.raw[:count])
        while count:
            data = incoming.recv(count)
            if not data:
                raise TLSFailure("TCP connection closed during TLS record transfer")
            if ssl.require("BIO_write", receiver.incoming, data, len(data)) != len(data):
                raise TLSFailure("Partial OpenSSL BIO write")
            count -= len(data)
    return length


@contextmanager
def listener():
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(3)
        yield server


@lru_cache
def windows_thread_counter():
    kernel = ct.WinDLL("kernel32", use_last_error=True)
    current_thread = bind(kernel, "GetCurrentThread", ct.c_void_p)()
    query_cycles = bind(
        kernel, "QueryThreadCycleTime", ct.c_int, ct.c_void_p, ct.POINTER(ct.c_uint64),
    )

    def read_cycles():
        count = ct.c_uint64()
        if not query_cycles(current_thread, ct.byref(count)):
            raise ct.WinError(ct.get_last_error())
        return count.value

    return read_cycles


def exchange(stack, server_socket, client_context, server_context, group, *,
             server_name=SERVER_NAME, client_name=CLIENT_NAME):
    """Verify a fresh mTLS connection and return timing and record-size evidence."""
    client = Connection(stack, client_context, server_name)
    server = Connection(stack, server_context, client_name, server=True)
    read_cycles = windows_thread_counter() if os.name == "nt" else None
    with socket.socket() as client_wire:
        client_wire.settimeout(3)
        connected_start = perf_counter_ns()
        client_wire.connect(server_socket.getsockname())
        accepted, _ = server_socket.accept()
        with accepted as server_wire:
            server_wire.settimeout(3)
            handshake_start = perf_counter_ns()
            cpu_start = process_time_ns()
            cycles_start = read_cycles() if read_cycles else None
            client_bytes, server_bytes = handshake(client, client_wire, server, server_wire)
            cycles_end = read_cycles() if read_cycles else None
            cpu_end = process_time_ns()
            handshake_end = perf_counter_ns()
            client.send(b"ping")
            transfer(client, client_wire, server, server_wire)
            server.expect(b"ping")
            server.send(b"pong")
            transfer(server, server_wire, client, client_wire)
            client.expect(b"pong")
            connected_end = perf_counter_ns()

    actual = client.negotiated_group()
    peer_group = server.negotiated_group()
    if actual.casefold() != group.casefold() or peer_group.casefold() != group.casefold():
        raise TLSFailure(f"Expected TLS group {group}, negotiated {actual} / {peer_group}")
    return {
        "negotiated_group": actual,
        "handshake_ms": (handshake_end - handshake_start) / 1_000_000,
        "connection_ms": (connected_end - connected_start) / 1_000_000,
        "handshake_cpu_ms": (cpu_end - cpu_start) / 1_000_000,
        "handshake_cpu_cycles": cycles_end - cycles_start if read_cycles else None,
        "client_tls_bytes": client_bytes,
        "server_tls_bytes": server_bytes,
        "handshake_tls_bytes": client_bytes + server_bytes,
    }


def handshake(client, client_wire, server, server_wire):
    client_done = server_done = False
    client_bytes = server_bytes = 0
    for _ in range(12):
        if not client_done:
            client_done = client.advance_handshake()
            client_bytes += transfer(client, client_wire, server, server_wire)
        if not server_done:
            server_done = server.advance_handshake()
            server_bytes += transfer(server, server_wire, client, client_wire)
        if client_done and server_done:
            return client_bytes, server_bytes
    raise TLSFailure("TLS handshake did not finish within the local flight limit")
