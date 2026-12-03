# Member 2 final review

## Two-minute introduction

Our project explores how services in a Kubernetes mesh can verify who they are
talking to and protect traffic that an observer might store for years. Member 1
owns cluster infrastructure and isolation. Member 3 owns policy and monitoring.
I own cryptographic key establishment, workload certificates, mutual TLS and
certificate lifecycle.

I used X25519 and ML-KEM-768 in two ways. The primitive demo shows each side
deriving the same secret and combines both inputs with HKDF. The TLS lab uses
OpenSSL's standardized hybrid group `X25519MLKEM768` to negotiate a session.
The peers separately authenticate with X.509 certificates and an explicit
trust root. The hybrid-only profile refuses classical fallback. The
certificate tests cover ECDSA and ML-DSA-65 signatures.

For rotation, the workload generates a new key locally and sends a CSR for
signing. A candidate must match the local key and the expected identity and
chain before it becomes active. A local hybrid mTLS service continues to use the
same listener while it loads the new certificate. We also used a disposable
Vault server to sign and revoke certificates and verified the imported OPA
policy separately. The recorded benchmark compares 100 successful handshakes per
group and measures availability during ten rotations. The live Kubernetes mesh
and composite X.509 signatures are the remaining verification work.

## Week-by-week status

| Week | Verified locally | Team integration and remaining evidence |
|---|---|---|
| 1 | X25519, ML-KEM-768, HKDF, ECDSA and ML-DSA-65 CAs and leaves, SAN and expiry checks | RFC 10073 composite X.509 needs a compatible issuer and TLS backend |
| 2 | X25519 and X25519MLKEM768 mTLS, mutual identity checks, rejection tests and TLS benchmarks. Envoy configs passed a static YAML check in the baseline. | Native Envoy validation and two-proxy test need Envoy 1.39+ with the supported group and log operators. Kind and in-mesh OPA are pending. |
| 3 | Renewal watcher, fresh workload keys, serial and validity history, atomic activation, failure retention, local reload, session guard, live Vault signing and revocation sync | Confirm Member 3's team Vault mounts, identity policies and revocation delivery. Connect Member 1's node isolation and mesh drain controls. |
| 4 | Fresh 100-per-profile handshake and CPU measurements, 10 measured rotations, availability probes, OPA policy evaluation, review demo and migration plan | Reproduce results through the team sidecars and measure native memory, cluster availability and revocation propagation there. |

## Architecture and team handoff

```text
Local evidence
  client -> TCP loopback -> OpenSSL TLS 1.3 (mTLS) -> test service
  leaf key -> local CSR -> local CA or Vault PKI over verified HTTPS
           -> validated versioned credential -> active pointer -> next connection

Team target
  workload A -> outbound Envoy -> pinned hybrid mTLS -> inbound Envoy -> workload B
                                                    -> verified identity -> OPA policy
  Vault signer -> certificate delivery and revocation feed -> sidecar credential reload
  Member 1 networking -> workload segmentation and compromised-node isolation
```

The code uses Python, PowerShell, OpenSSL, and on the optional live paths,
Vault and OPA. Envoy and Kind define the next environment for verifying the team
deployment. The [Week 1–2 guide](member2-week1-week2.md) has the key
establishment construction and native mTLS test coverage.

- **Member 1** supplied [the single-node Kind config](../infrastructure/cluster/kind-config.yaml), imported from `ef79c29` on `member1-infrastructure`. The branch tip was `8852bbe` at fetch. Agree on workload names, SANs, namespace, sidecar port, image digest, trust source and network quarantine before running the team lab. The imported Kind config provisions the cluster shape.
- **Member 3** supplied [the Rego policy](../policy/rego/access_control.rego), imported from `91db4c3` on `member3-security-ops`. The branch tip was `bffab7c` at fetch. OPA 1.4.2 accepted a service read of `payment` and denied service writes, guest deletion and an unknown role in the local policy tests. The branch's Flask `/authorize` expects a JSON `subject.role`. A safe Envoy adapter must derive that role from a verified workload identity, provide the action and resource from trusted request context, and fail closed if the policy service is unavailable. Its interface and TLS+policy deployment remain to be verified. The branch contained no Vault setup beyond placeholders. [Envoy external authorization API](https://www.envoyproxy.io/docs/envoy/v1.40.1/api-v3/extensions/filters/http/ext_authz/v3/ext_authz.proto)

On a Linux development host, use the team image with a verified TLS backend.
Run `python3 tests/integration/test_envoy.py -v` with `ENVOY` set to the
Envoy executable. That test validates both bootstraps, checks actual service
traffic and confirms the negotiated group in both access logs. Use
`kind create cluster --name member2-review --config infrastructure/cluster/kind-config.yaml`
once Docker and Kind are available, then deploy the agreed workloads and
authorization adapter. Windows had no Envoy, Docker, kubectl or Kind on PATH.
An approved WSL check reported that no distributions were installed. The runtime
test and cluster deployment therefore remain open. [Envoy TLS group release notes](https://www.envoyproxy.io/docs/envoy/v1.40.0/version_history/v1.39/v1.39.0)

## Certificate lifecycle

The watcher checks the expiry window and runs at a configurable interval.
It generates a fresh key in a private generation directory and requests a
signature for the CSR. It checks the trust chain against the pinned CA, the
role extensions, exact DNS SAN, current validity and key match. One atomic
state-file replacement makes the validated generation active. The status and
history commands expose public identifiers and validity times. Concurrent
writers use a short publication lock and detect a competing successful renewal.
If issuance or verification fails, the current usable certificate stays active.

The local service swaps the OpenSSL context for future connections while keeping
the listener open. A connection can continue across an ordinary renewal. The
lab checks validity and the local revocation state before each protected
request and closes both local sockets when it detects an invalid or revoked
credential. Completed requests stay completed. Retired keys
remain in restricted generation directories for this lab. Define retention and
remove retired key files after the deployment confirms that all consumers have
switched. The review script uses temporary directories.

Vault signs at `<mount>/sign/<role>` over HTTPS with a verified server CA.
Use a separate workload token for signing and a revocation-reader token for
`LIST <mount>/certs/revoked`. Feed revocations to each affected service store
with `sync-vault-revocations`, then confirm new handshakes are blocked and
old sessions are closed at their next guarded request. For a compromised node,
Member 1 should quarantine network access and drain proxy connections as well.
The application guard and polling leave a propagation window. The clustered
revocation path and rate of convergence have no measured results yet.
[Vault PKI sign and revocation API](https://developer.hashicorp.com/vault/api-docs/secret/pki)

Vault 2.2.2 was exercised locally with ECDSA and ML-DSA-65 PKI mounts, role-bound
signing tokens and a read-only revocation token. Both certificate types
completed hybrid mTLS with credentials issued by Vault. A wrong role and
wrong Vault HTTPS trust anchor were rejected. The Vault role allows the
specific SAN and EKU and sets `basic_constraints_valid_for_non_ca=true`.
Vault's standalone ML-DSA support and the local OpenSSL support leave
composite X.509 as a separate interoperability requirement. The tested
OpenSSL 3.5.4 default provider exposes no RFC 10073 composite signature.
Envoy composite and ML-DSA authentication remain unverified. If a team Vault
version only supports classical PKI, keep the ML-DSA issuer external and use
Vault's workload authentication to authorize CSR submission to that issuer.
Keep workload private keys local in both designs. [Vault PKI key types](https://developer.hashicorp.com/vault/api-docs/secret/pki) · [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html)

## 5–10 minute demonstration

1. Spend one minute on the architecture and the three controls. Key establishment protects traffic, authentication verifies peers and OPA authorizes actions.
2. Show the OpenSSL version and algorithms. Run the X25519, ML-KEM and HKDF demo.
3. Show the ECDSA and ML-DSA certificate tests. Point to the SAN, signature and validity in the public certificate.
4. Run the mTLS suite. Show the authorized connection, missing or wrong certificates, SAN mismatch and classical fallback rejection.
5. Run the rotation tests. Show the new serial, the persistent listener and a revoked established session rejecting its next request.
6. Show Vault CSR signing and the OPA allow/deny results if their executables are available. Explain the difference between a local policy test and the team service chain.
7. Show the measured benchmark means, bytes and availability numbers. Mention the missing Envoy and Kind evidence and the composite certificate requirement.

### Setup and individual commands

Use Windows x64 with Python 3.13+, Git for Windows and native OpenSSL 3.5+.
Git for Windows exposes its matching OpenSSL binary and DLLs under `mingw64/bin`.
The core script needs only Python's standard library. `pytest` is optional.
Install portable Vault and OPA from official releases, verify the downloads
against the published checksums and set their executable paths if they are
outside PATH. The Windows lab used Vault 2.2.2 and OPA 1.4.2. [Vault release binaries](https://releases.hashicorp.com/vault/2.2.2/) · [OPA release binaries](https://github.com/open-policy-agent/opa/releases/tag/v1.4.2)

```powershell
# In the Git checkout
$env:OPENSSL = Join-Path $env:ProgramFiles 'Git/mingw64/bin/openssl.exe'
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/demo.ps1 -Short

# Individual review steps
& $env:OPENSSL version
& $env:OPENSSL list -tls1_3 -tls-groups
python crypto/hybrid/demo.py
$lab = 'certificates/review-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
python pki/ca/generate.py "$lab/ec"
python pki/ca/generate.py "$lab/ml-dsa" --algorithm ML-DSA-65
& $env:OPENSSL x509 -in "$lab/ml-dsa/server.crt" -noout -enddate -ext subjectAltName,extendedKeyUsage
python tests/integration/test_member2.py -v MutualTLSTests
python tests/integration/test_rotation.py -v
python tests/integration/test_vault.py -v
python tests/integration/test_team_policy.py -v
python tests/integration/test_envoy.py -v
python -m unittest discover -v -s tests/integration
python benchmarks/handshake/run.py --samples 100 --warmups 10 --summary
python benchmarks/handshake/rotation.py --rotations 10
```

For a hands-on local certificate lifecycle, use these commands after CA issuance.
The active store is ignored by Git because the example places it under
`certificates/`. The watcher retries periodically and records a failure if
it cannot renew. Stop it with Ctrl+C.

```powershell
$state = @('--state', "$lab/server-rotation", '--identity', 'server.mesh.test', '--trust', "$lab/ec/ca.crt")
python pki/rotation/manage.py @state rotate --local-ca "$lab/ec"
python pki/rotation/manage.py @state status
python pki/rotation/manage.py @state rotate --local-ca "$lab/ec" --force
python pki/rotation/manage.py @state history
python pki/rotation/manage.py @state watch --local-ca "$lab/ec" --period 60
```

For a configured development Vault, set `VAULT_ADDR`, `VAULT_CACERT` and
`VAULT_TOKEN_FILE` using a verified HTTPS origin, the Vault HTTPS trust root
and a private file containing a short-lived workload token. The `--trust`
path remains the workload PKI trust root. Use the role's configured SAN and
TTL, and a separate token for the revocation sync. The disposable Vault test
requires only a local executable and bootstraps its own test tokens.

```powershell
$vaultState = @('--state', "$lab/vault-server", '--identity', 'server.mesh.test', '--trust', '<workload-PKI-root.crt>')
python pki/rotation/manage.py @vaultState rotate --vault-mount pki --vault-role server --vault-ttl 20m
# Switch VAULT_TOKEN_FILE to the read-only revocation token before this command.
python pki/rotation/manage.py @vaultState sync-vault-revocations --vault-mount pki
```

## Final benchmark evidence

| Measurement | X25519 | X25519MLKEM768 |
|---|---:|---:|
| Verified / attempted connections | 100 / 100 | 100 / 100 |
| Mean TLS handshake | 1.364 ms | 1.568 ms |
| TLS handshake min / max | 1.065 / 2.726 ms | 1.181 / 2.878 ms |
| TLS handshake median | 1.327 ms | 1.521 ms |
| TLS handshake P95 / P99 | 1.829 / 2.103 ms | 2.139 / 2.675 ms |
| TLS handshake sample standard deviation | 0.267 ms | 0.305 ms |
| Mean TLS record bytes | 2,648 | 4,912 |
| Mean CPU cycles | 3,284,764 | 3,739,030 |
| End-to-end mean / median | 7.674 / 1.761 ms | 7.167 / 2.004 ms |

The final Windows loopback run had 10 warm-ups per group. In this run hybrid
handshakes averaged **15.0% more time**, **85.5% more TLS bytes** and
**13.8% more CPU cycles**. The end-to-end measurements had wide spread and
opposite trends in the mean and median. Memory overhead and production
performance remain unmeasured. The [JSON summary](../benchmarks/results/final-openssl.json)
and [CSV samples](../benchmarks/results/final-openssl.csv) contain the full
statistics and measured groups. [The baseline](member2-week1-week2.md#recorded-benchmark)
recorded 12.6% mean handshake overhead in a separate run.

During ten local rotations with a single persistent listener, **86/86**
hybrid mTLS probes passed, including **80/80** overlapping rotation. Mean
activation was **161.4 ms** and the first successful request with the new
credential was observed after **179.0 ms** on average. These are sampled
results from a local lab. See the [rotation JSON](../benchmarks/results/local-rotation.json),
[change timings](../benchmarks/results/local-rotation-changes.csv) and
[probe data](../benchmarks/results/local-rotation-probes.csv).

## Final test and security results

The full Windows suite reported **28 passed, 0 failed, 2 skipped**, plus
23 passing subtests. Both runners exercised the disposable Vault server and
the imported Rego policy on real executables. Live Envoy and the Unix-only
mode test were skipped. The previous Windows ACL check covered the private CA
and leaf-key directories. The rehearsed short PowerShell demo finished with
**10 sections passed, 0 failed and 1 skipped** for live Envoy.

The security suite covered low-order X25519 input, truncated and altered
ML-KEM ciphertext, expired leaves, missing and untrusted certificates,
incorrect DNS SANs and incompatible TLS groups. Rotation tests covered a
wrong issuer, key mismatch, wrong identity, failed validation retaining an
active generation, concurrent writers and rejection of a revoked session.
The Vault tests verified TLS trust, denial by signing policy and enforcement
after revocation import. The signed leaf public key had to match the fresh
workload key before activation.

## Git checkout and review readiness

The existing branch was cloned into
`D:\Zaalima Development\post-quantum-zero-trust-mesh-member2-pqc-pki\.member2-checkout`.
The original extracted files remain in the parent folder. Changes are
organized by capability and pushed only to `member2-pqc-pki`. Inspect this
review's complete commit history with `git log --oneline 348fce6..HEAD`.
[Assigned GitHub branch](https://github.com/gnapiika/post-quantum-zero-trust-mesh/tree/member2-pqc-pki)

The Week 1–2 transfer added the OpenSSL loader, primitive and CA scripts, TLS
and benchmarking harness, Envoy TLS contexts, integration tests, baseline
JSON/CSV and the Week 1–2 guide. The final work added the rotation manager,
issuers and loopback service, Vault client, rotation benchmark, final JSON/CSV
samples, three integration test files, the PowerShell demo and this guide.
The Kind and Rego files are the two team imports. The README, ignore rules,
handshake benchmark command, Week 1–2 guide and migration roadmap were also
updated. Use `git diff --name-status 348fce6 HEAD` for every file path.

The review can demonstrate the local cryptographic and certificate lifecycle,
Vault and OPA. The mesh deployment, cluster-level availability and revocation,
and composite PKI should be presented as open items. The
[migration roadmap](migration-roadmap.md) describes acceptance gates and the
controlled Harvest Now, Decrypt Later demonstration.

## Viva questions and answers

| Question | Answer |
|---|---|
| 1. What problem does the project address? | It combines workload authentication, authorization and segmentation with hybrid key establishment to protect service traffic. |
| 2. What did Member 2 implement? | Cryptographic key establishment, CA and leaf issuance, mTLS controls, certificate rotation, Vault integration and measurement. |
| 3. What does X25519 contribute? | It is classical elliptic-curve Diffie–Hellman. Each side combines its private key with the peer's public key to obtain the same shared secret. |
| 4. How does ML-KEM-768 work? | The sender encapsulates with a public key to obtain a ciphertext and a shared secret. The recipient decapsulates with the private key. |
| 5. Why combine X25519 and ML-KEM? | A standardized hybrid design aims to preserve confidentiality if at least one component remains secure under the construction's assumptions. |
| 6. What does HKDF do in your primitive demo? | It derives a fixed-length, domain-separated result from both shared secrets. TLS uses its own authenticated key schedule. |
| 7. What does ML-DSA do? | It creates and verifies digital signatures. It authenticates certificates and handshake transcripts when the TLS implementation supports the signature scheme. |
| 8. What is a composite X.509 signature? | A single signature scheme combining ML-DSA and a traditional signature with specified encoding and verification rules. |
| 9. What does mTLS add? | The client and server each authenticate the other using a trusted chain, role usages, identity and proof of private-key possession. |
| 10. What is a CSR? | A request signed by the workload's private key that carries its public key and requested identity. The issuer checks it before signing a certificate. |
| 11. Why verify the SAN? | A certificate from the right CA can still belong to the wrong workload. The expected DNS SAN binds the connection to the intended identity. |
| 12. What stops classical fallback? | The hybrid profile offers only X25519MLKEM768. A classical-only peer cannot negotiate that connection. |
| 13. How did you verify the group? | The local code reads the negotiated group from both OpenSSL sessions. The optional Envoy test uses its TLS group log fields. |
| 14. How do you protect replacement keys? | Generate them locally in private directories and send only the CSR to Vault. Keep key and certificate paired by activating a generation atomically. |
| 15. What happens when the issuer fails? | The replacement is discarded. The current validated credential remains usable only while valid and unrevoked. |
| 16. What does the rotation benchmark prove? | All 86 sampled requests passed in one local run, with 80 overlapping rotation. The result describes that listener and workload. |
| 17. What happens to established sessions after ordinary renewal? | New connections use the updated context. A current session may continue until the lab guard detects invalidity or revocation. |
| 18. How does revocation reach a running service? | Vault records the serial. A separate reader imports it into local state. The lab rejects the next protected request and closes the session. |
| 19. Why is network quarantine also useful? | It restricts a compromised node while certificate status and connection drain propagate. |
| 20. How does Vault authenticate the signer client? | A short-lived role-scoped token authorizes the signing path over verified HTTPS. The workload never sends its private key. |
| 21. Is a valid certificate enough to perform an action? | Authentication establishes identity. Authorization still evaluates the action and resource against policy. |
| 22. Why did hybrid handshakes use more bytes? | The ML-KEM public key and ciphertext add data to the TLS key shares. |
| 23. Why distinguish handshake and connection latency? | The handshake timer covers TLS negotiation. The connection timer also covers TCP and the application exchange. |
| 24. What does Harvest Now, Decrypt Later mean? | An observer records encrypted traffic today and attempts to recover it with future capabilities. The demo illustrates the threat and shows that hybrid key establishment was negotiated. |
| 25. Why is live Envoy still separate? | Envoy has its own TLS backend, group support and runtime settings. OpenSSL lab results cannot establish that a specific sidecar image or deployment works. |
