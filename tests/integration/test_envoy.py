"""Validate both Envoy TLS contexts and exercise loopback traffic with Envoy installed."""

from contextlib import ExitStack
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
from textwrap import indent
from threading import Thread
from time import monotonic, sleep
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from benchmarks.handshake.tls import CLASSICAL, HYBRID
from crypto._openssl import executable, require_private_directories
from pki.ca.generate import SERVER_NAME, generate, issue_leaf


TLS_CONFIG = ROOT / "envoy" / "tls"
BODY = b"member2 laboratory service"


class LabService(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, *args):
        pass


def certificate_view(source, directory, role):
    directory.mkdir(mode=0o700)
    for filename in ("ca.crt", f"{role}.crt", f"{role}.key"):
        shutil.copy2(source / filename, directory / filename)
    return directory


def cert_paths(template, directory):
    for path in directory.iterdir():
        template = template.replace(f"/certs/{path.name}", json.dumps(path.as_posix()))
    return template


def client_config(port, upstream_port, directory):
    fragment = cert_paths((TLS_CONFIG / "member2-upstream.yaml").read_text(encoding="utf-8"), directory)
    return f"""
static_resources:
  listeners:
  - name: outbound
    address: {{socket_address: {{address: 127.0.0.1, port_value: {port}}}}}
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          '@type': type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: member2_outbound
          access_log:
          - name: envoy.access_loggers.stdout
            typed_config:
              '@type': type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog
              log_format:
                text_format_source:
                  inline_string: "member2 upstream group=%UPSTREAM_TLS_GROUP% status=%RESPONSE_CODE%\\n"
          route_config:
            name: outbound
            virtual_hosts:
            - name: lab
              domains: ['*']
              routes:
              - match: {{prefix: /}}
                route: {{cluster: mesh_server}}
          http_filters:
          - name: envoy.filters.http.router
            typed_config:
              '@type': type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
  clusters:
  - name: mesh_server
    type: STATIC
    connect_timeout: 2s
    load_assignment:
      cluster_name: mesh_server
      endpoints:
      - lb_endpoints:
        - endpoint:
            address: {{socket_address: {{address: 127.0.0.1, port_value: {upstream_port}}}}}
{indent(fragment, '    ')}
"""


def await_evidence(process, log, check):
    until = monotonic() + 12
    while monotonic() < until:
        content = log.read_text(encoding="utf-8", errors="replace")
        if check(content):
            return
        if process.poll() is not None:
            break
        sleep(0.05)
    raise AssertionError(f"Envoy did not produce the expected result. {log.name}\n{content[-4000:]}")


def launch(stack, envoy, config, port):
    options = [envoy, "-c", str(config), "--disable-hot-restart", "--concurrency", "1"]
    checked = subprocess.run([*options, "--mode", "validate"], capture_output=True, text=True, timeout=15)
    if checked.returncode:
        raise AssertionError(f"Envoy rejected {config.name}\n{checked.stdout}\n{checked.stderr}")
    log = config.with_suffix(".log")
    stream = stack.enter_context(log.open("wb"))
    process = stack.enter_context(subprocess.Popen(
        [*options, "--file-flush-interval-msec", "100"], stdout=stream, stderr=subprocess.STDOUT,
    ))

    def stop():
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    stack.callback(stop)

    def listening(_):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            return False

    await_evidence(process, log, listening)
    return process, log


class EnvoyTests(unittest.TestCase):
    def test_live_hybrid_mtls(self):
        envoy = shutil.which(os.environ.get("ENVOY", "envoy"))
        if not envoy and "ENVOY" in os.environ:
            self.fail("ENVOY is set but the executable could not be found")
        if not envoy:
            self.skipTest("Envoy executable unavailable; live validation requires Envoy 1.39+")
        require_private_directories()
        version = subprocess.check_output([envoy, "--version"], text=True, timeout=10).strip()
        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            pki, untrusted = root / "pki", root / "untrusted"
            generate(pki)
            generate(untrusted)
            server_material = certificate_view(pki, root / "server-certs", "server")
            client_material = certificate_view(pki, root / "client-certs", "client")
            issue_leaf(pki, "client", "wrong.mesh.test", "EC")

            app = stack.enter_context(HTTPServer(("127.0.0.1", 0), LabService))
            worker = Thread(target=app.serve_forever, daemon=True)
            worker.start()
            stack.callback(worker.join, 5)
            stack.callback(app.shutdown)
            with socket.socket() as downstream_port, socket.socket() as outbound_port:
                downstream_port.bind(("127.0.0.1", 0))
                outbound_port.bind(("127.0.0.1", 0))
                downstream, outbound = downstream_port.getsockname()[1], outbound_port.getsockname()[1]
            server_yaml, client_yaml = root / "server.yaml", root / "client.yaml"
            server = cert_paths((TLS_CONFIG / "member2-server.yaml").read_text(encoding="utf-8"), server_material)
            server_yaml.write_text(
                server.replace("port_value: 8443", f"port_value: {downstream}")
                .replace("port_value: 8080", f"port_value: {app.server_port}"),
                encoding="utf-8",
            )
            client_yaml.write_text(client_config(outbound, downstream, client_material), encoding="utf-8")
            server_proxy = launch(stack, envoy, server_yaml, downstream)
            client_proxy = launch(stack, envoy, client_yaml, outbound)

            request = HTTPConnection("127.0.0.1", outbound, timeout=4)
            try:
                request.request("GET", "/service")
                response = request.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.read(), BODY)
            finally:
                request.close()
            for direction, (process, log) in (("upstream", client_proxy), ("downstream", server_proxy)):
                expected = f"member2 {direction} group={HYBRID} status=200"
                await_evidence(process, log, lambda content: expected.casefold() in content.casefold())

            valid = self.direct_request(downstream, client_material, client_material)
            self.assertEqual(valid.returncode, 0, valid.stderr.decode(errors="replace"))
            self.assertIn(b"HTTP/1.1 200", valid.stdout)
            self.assertIn(f"Negotiated TLS1.3 group: {HYBRID}".lower().encode(), valid.stderr.lower())
            for claim, certificate, hostname, group in (
                ("missing client leaf", None, SERVER_NAME, HYBRID),
                ("untrusted client leaf", untrusted, SERVER_NAME, HYBRID),
                ("wrong client SAN", pki, SERVER_NAME, HYBRID),
                ("wrong server identity", client_material, "wrong.mesh.test", HYBRID),
                ("classical-only peer", client_material, SERVER_NAME, CLASSICAL),
            ):
                with self.subTest(claim=claim):
                    rejected = self.direct_request(downstream, client_material, certificate, hostname, group)
                    self.assertNotEqual(rejected.returncode, 0)
                    self.assertNotIn(b" 200 ", rejected.stdout)
            print(f"Envoy group evidence on both sides of the mesh hop: {HYBRID}; {version}")

    @staticmethod
    def direct_request(port, trust, certificate, hostname=SERVER_NAME, group=HYBRID):
        options = [executable(), "s_client", "-connect", f"127.0.0.1:{port}", "-servername",
                   SERVER_NAME, "-tls1_3", "-groups", group, "-CAfile", str(trust / "ca.crt"),
                   "-no-CApath", "-no-CAstore", "-verify_return_error", "-verify_hostname", hostname,
                   "-brief", "-ign_eof"]
        if certificate:
            options += ["-cert", str(certificate / "client.crt"), "-key", str(certificate / "client.key")]
        return subprocess.run(
            options, capture_output=True, timeout=6,
            input=b"GET /service HTTP/1.1\r\nHost: server.mesh.test\r\nConnection: close\r\n\r\n",
        )


if __name__ == "__main__":
    unittest.main()
