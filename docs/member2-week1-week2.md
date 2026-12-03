# Member 2 — Weeks 1 and 2

This records the initial ZIP-based verification. The original lab was subsequently
transferred to the Git-connected checkout and pushed on the assigned branch.
See the [final review guide](member2-final-review.md) for the current Git status,
integration work and measurements.

## Status on 3 December 2026

| Scope | Status | Evidence |
|---|---|---|
| Week 1 local cryptography and PKI | Verified | X25519 and ML-KEM-768 key establishment, OpenSSL HKDF, ECDSA and ML-DSA-65 CA and leaf issuance, chain and expiry checks |
| Week 2 local OpenSSL mTLS | Verified | Both endpoints checked the negotiated group and the peer's CA and DNS SAN. Negative tests rejected invalid credentials, identities and group combinations. |
| Benchmarks | Verified | 100 measured connections and 10 warm-ups per group, with JSON and CSV evidence |
| Composite X.509 signatures | Open | The local OpenSSL 3.5.4 default provider exposes single-algorithm ML-DSA signatures. A compatible composite provider and Envoy backend still need verification. |
| Envoy lab | Configured and statically checked | Both source files and rendered bootstraps parsed. Native Envoy validation and the two-proxy test require an Envoy executable. |
| Kubernetes, OPA and team integration | Blocked | Infrastructure and policy directories only contain placeholders in the supplied snapshot. The team branches could not be fetched. |
| Git commits and push | Blocked | The working directory has no `.git` metadata. GitHub was unreachable in the sandbox and the elevated retry was denied. |

The original workspace matched the supplied Week 1–2 archive before this work. Its three integration tests passed once the installed OpenSSL was located. Its saved benchmark timed 20 requests per group across CLI startup, TLS and HTTP. The results below come from a fresh run with separate handshake and connection timings.

## Architecture and cryptography

The local lab has an OpenSSL client and server on TCP loopback. In the Envoy lab, a local caller sends HTTP to the outbound Envoy. The outbound Envoy uses mandatory hybrid mTLS to reach the inbound Envoy, which forwards the request to a loopback service. Each Envoy gets the CA certificate and its own leaf certificate and key. The CA key stays with the issuer.

The standalone key-establishment demonstration exchanges X25519 public keys and compares the resulting 32-byte ECDH secrets. It generates an ML-KEM-768 key, encapsulates to the public key, decapsulates with the private key, and compares the 32-byte KEM secrets. OpenSSL HKDF-SHA256 derives a 32-byte demonstration key from `X25519 secret || ML-KEM-768 secret` with a zero salt and the domain-separation label `mesh-demo-v1`. The primitive demonstration omits peer authentication and is intended for the local review. The network path uses OpenSSL's native TLS 1.3 key schedule and the `X25519MLKEM768` group. [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html) · [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)

The lab CA issues a seven-day client leaf with `clientAuth` and a seven-day server leaf with `serverAuth`. Both have DNS SANs and digital-signature key usage. The 30-day root has `CA:TRUE`, a zero path-length limit and signing usages. The generator creates CSRs, checks leaf purposes and identities, verifies chains and validity, and refuses to reuse a CA directory. The native mTLS lab verifies only the configured root, requires a client leaf and enforces an exact DNS SAN on both peers. Each enabled mode allows a single TLS 1.3 group. The tests check that a hybrid-only peer and an X25519-only peer cannot connect.

ECDSA P-256 authenticates the benchmark connections. A separate local test verified a hybrid TLS 1.3 connection using ML-DSA-65 certificates at both ends. ML-KEM provides key establishment and ML-DSA signs certificates and handshake authentication messages. RFC 10073 defines composite X.509 signatures that combine ML-DSA and a traditional signature. In the tested OpenSSL 3.5.4 build, `openssl list -signature-algorithms -provider default` showed standalone ML-DSA and exposed no composite ML-DSA signatures. An RFC 10073-compatible provider is a candidate for a separate certificate experiment. Issuance, certificate-chain verification and TLS authentication would each need to work with the exact provider and Envoy backend before the composite requirement can be signed off. [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) · [OpenSSL ML-DSA](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/) · [Open Quantum Safe provider compatibility](https://github.com/open-quantum-safe/oqs-provider#using-with-openssl--35)

## Environment and commands

The verified environment was Windows 11 build 26300, Python 3.13.9 and Git for Windows 2.51.2. Git ships the tested native OpenSSL 3.5.4 CLI and matching DLLs under `mingw64\bin`. Python's built-in `ssl` reported OpenSSL 3.0.18, so the lab loads the matching OpenSSL libraries directly. The local code requires no pip packages. On Windows, use x64 Python 3.13 or newer for private directory ACLs. Docker, Kind, kubectl and Envoy were unavailable on PATH. The WSL command was present, but enumeration returned `Wsl/EnumerateDistros/Service/E_ACCESSDENIED` and the elevated check was denied. The Kali distribution and WSL runtime capabilities remain unverified. [Python directory permissions](https://docs.python.org/3.13/library/os.html#os.mkdir)

Run from the repository root in PowerShell. Use fresh certificate output directories on each demo run.

```powershell
$env:OPENSSL = Join-Path $env:ProgramFiles 'Git\mingw64\bin\openssl.exe'
python --version
git --version
& $env:OPENSSL version
& $env:OPENSSL list -tls1_3 -tls-groups
& $env:OPENSSL list -tls-signature-algorithms -tls1_3
python crypto/hybrid/demo.py
$lab = 'certificates/lab-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
python pki/ca/generate.py "$lab/ec"
python pki/ca/generate.py "$lab/ml-dsa" --algorithm ML-DSA-65
python -m unittest discover -v -s tests/integration
python benchmarks/handshake/run.py --samples 100 --warmups 10 --output benchmarks/results/local-openssl.json
```

On Linux or WSL, use Python 3.10+ and a matching OpenSSL 3.5.x or newer compatible 3.x CLI and libraries. Use `python3` where required. Set `OPENSSL` to the executable and `OPENSSL_LIB_DIR` to the matching library directory if they are outside the defaults. For a separate Linux OpenSSL prefix alongside an older system build, launch the lab process with the matching directory in its process-scoped `LD_LIBRARY_PATH`. Use a private Linux filesystem location for lab keys so POSIX modes apply.

The native mTLS tests can be run on their own.

```sh
python tests/integration/test_member2.py -v MutualTLSTests
```

## Envoy handoff

[Server bootstrap](../envoy/tls/member2-server.yaml) and [upstream transport socket](../envoy/tls/member2-upstream.yaml) pin TLS 1.3 and `X25519MLKEM768`. Both configure an explicit trust root and exact peer DNS SAN. The upstream sends SNI and a client leaf. The downstream requires the client leaf. The lab binds to loopback. `/` serves a direct response, and `/service` routes to a loopback app on port 8080. The lab's defaults are `client.mesh.test`, `server.mesh.test` and inbound port 8443. Envoy builds default to BoringSSL, and Envoy 1.39 introduced the TLS group access-log operators used by the live test. The team's image tag, digest and linked backend still need confirmation. [Envoy TLS backends](https://github.com/envoyproxy/envoy/blob/main/bazel/SSL.md) · [Envoy TLS documentation](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/security/ssl) · [Envoy 1.39 release notes](https://www.envoyproxy.io/docs/envoy/v1.40.0/version_history/v1.39/v1.39.0)

With an Envoy 1.39+ executable available in an isolated Linux or WSL environment, run the live test.

```sh
envoy --version
ENVOY="$(command -v envoy)" python3 tests/integration/test_envoy.py -v
```

The test renders both bootstraps and runs `envoy --mode validate` on each. It starts a local app and two Envoy processes on loopback, verifies an HTTP 200 and the app payload, and checks `X25519MLKEM768` in both Envoy access logs. A direct OpenSSL client request also checks the negotiated group, plus rejection of missing, untrusted and wrong-client-SAN certificates, a wrong server identity and a classical-only peer.

- **Member 1** supplies the actual image, cluster and service names, ports, namespaces, workload identities, and certificate mounts. Map the names here to the agreed DNS SANs or agreed identity type before deployment. Mount the relevant leaf and public CA read-only and make the key readable only by the sidecar runtime identity. Run native config validation and repeat the peer-identity and negotiated-group checks through the team sidecars in an isolated Kind cluster.
- **Member 3** supplies the OPA policy and Envoy authorization filter. Keep authorization in the service path and verify a permitted authenticated request, a policy-denied authenticated request and TLS rejection before policy evaluation. The snapshot contained no OPA config to exercise.

## Recorded benchmark

The [JSON results](../benchmarks/results/local-openssl.json) and [CSV samples](../benchmarks/results/local-openssl.csv) record 100 measured connections after 10 warm-ups per profile. The order alternates within each pair. Both profiles reuse their configured contexts, create fresh TLS sessions after each TCP connection, and disable TLS resumption and certificate compression. Handshake timing starts after TCP accept and ends when both OpenSSL peers complete TLS. Connection timing starts before TCP connect and includes an authenticated four-byte request and response. TLS bytes are counted at the record layer. Wall-clock results describe this Windows loopback run.

| Measurement | X25519 | X25519MLKEM768 |
|---|---:|---:|
| Successful / attempted | 100 / 100 | 100 / 100 |
| Failure rate | 0% | 0% |
| Handshake min / max, ms | 1.091 / 1.875 | 1.218 / 2.352 |
| Handshake mean / median, ms | 1.330 / 1.284 | 1.497 / 1.433 |
| Handshake P95 / P99, ms | 1.752 / 1.868 | 2.007 / 2.186 |
| Handshake sample standard deviation, ms | 0.186 | 0.226 |
| Connection min / max, ms | 1.342 / 26.570 | 1.519 / 25.749 |
| Connection mean / median, ms | 6.260 / 1.624 | 5.613 / 1.770 |
| Connection P95 / P99, ms | 23.665 / 26.105 | 21.638 / 23.963 |
| Connection sample standard deviation, ms | 7.787 | 7.009 |
| Mean handshake TLS bytes | 2,650.14 | 4,913.91 |
| Mean handshake CPU cycles | 3,222,620 | 3,581,520 |

Hybrid mean handshake latency increased **12.6%** and mean TLS handshake bytes increased **85.4%**. Mean CPU cycles for the two endpoints and record relay increased **11.1%**. The mean connection time fell **10.3%**, while the median rose and both profiles had wide connection-time distributions. The end-to-end latency comparison is inconclusive. CPU cycle counts are host-specific. The process CPU timer was coarse for single handshakes. Per-connection native memory is outside the recorded results. [Windows thread cycle counter](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-querythreadcycletime)

## Tests and security validation

The integration suite ran **18 tests, with 16 passed, 0 failed and 2 skipped**. A separate `python -m pytest -q` run reported the same totals and 17 passing subtests. The skips were the live Envoy test and the POSIX mode test on Windows. The Windows `icacls` check on the root, server and client key files showed inherited access limited to Owner Rights, SYSTEM and Administrators. The suite exercised low-order X25519 input, truncated ML-KEM ciphertext, ML-KEM implicit rejection, the dependency of the demo key on both inputs, expiry, CA overwrite protection, missing and untrusted certificates, SAN mismatches on both peers, and incompatible groups in both directions.

The YAML check parsed both Envoy source files and both rendered lab bootstraps and verified their TLS controls. A Git ignore check in a disposable worktree verified exclusions for generated lab material, keys, environment files, Vault token files and TLS key logs. A workspace scan found no PEM private keys or matching token patterns. The benchmark files contain timing, byte counts and group names. The lab commands use generated disposable keys and do not print private key or shared-secret material.

## Change inventory and Git

Compared with the supplied Week 1–2 archive, this work added `crypto/_openssl.py`, `benchmarks/handshake/tls.py`, `benchmarks/results/local-openssl.csv` and `tests/integration/test_envoy.py`. It modified `.gitignore`, `README.md`, this guide, `crypto/hybrid/demo.py`, `pki/ca/generate.py`, both Envoy TLS YAML files, `benchmarks/handshake/run.py`, `benchmarks/results/local-openssl.json` and `tests/integration/test_member2.py`. No teammate files were integrated.

Executed checks included `git status --short --branch`, `git branch --show-current`, `git remote -v`, `git ls-remote --symref`, `wsl --list --verbose`, the OpenSSL capability, primitive and PKI commands described above, the unittest suite, the 100-sample benchmark, `icacls`, `git check-ignore` and a local YAML parser. The three Git workspace commands reported `fatal: not a git repository (or any of the parent directories): .git`. The intended remote is `https://github.com/gnapiika/post-quantum-zero-trust-mesh.git`. Its branch lookup could not connect to port 443. No commit hashes or push exist for these changes. Recover the real checkout or a clone of the remote, then compare the listed files against `origin/member2-pqc-pki` before staging. The push destination after verification is `origin/member2-pqc-pki`.

## Review demonstration

1. Show `openssl version` and the TLS group list. Locate `X25519MLKEM768`.
2. Run the primitive demo and explain how ECDH and ML-KEM each provide a secret to the demonstration HKDF. Point out that TLS uses its own authenticated handshake and key schedule.
3. Generate the EC and ML-DSA lab CAs. Show the public `server.crt` SAN, EKU, expiry and signature algorithm with `openssl x509 -in <server.crt> -noout -text`. Leave private keys off screen.
4. Run `MutualTLSTests`. Show classical and hybrid mTLS success, ML-DSA authentication success, and failures for missing or wrong credentials, SANs and groups.
5. Open the benchmark results and compare handshake latency, TLS record size and the success count. Explain the difference between the handshake timer and connection timer.
6. With Envoy installed, run the optional live test and show both group log entries and the backend response. Until then, show the two TLS configs and describe the unresolved team integration and composite certificate requirements.

For the viva, explain the three independent controls. **Key establishment** protects session confidentiality using X25519 and ML-KEM. **Certificate authentication** checks who is on each end using trust chains, certificate usages, identities and signatures. **Authorization** decides which actions an authenticated identity may take. The local tests demonstrate the first two controls. OPA policy evaluation belongs to the integrated mesh.
