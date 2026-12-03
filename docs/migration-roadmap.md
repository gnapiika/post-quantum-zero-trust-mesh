# Enterprise post-quantum migration roadmap

## Policy and inventory

Inventory TLS listeners and clients, cryptographic libraries and sidecar images,
certificate authorities, trust bundles, validity windows and any data that
needs long-term confidentiality. For each service pair record whether TLS 1.3
and the selected hybrid group are supported, who owns the workload and which
service identity or policy gates its requests. Rank paths by sensitive data
lifetime and deployment criticality. Maintain the inventory with image versions
and evidence from negotiation and policy logs.

Use independent policy decisions for key establishment, certificate
authentication and authorization. A profile should name its permitted TLS
version and groups, certificate algorithms and issuer bundle, identity format,
revocation policy and evidence requirements. Keep settings under version control
and keep keys in a workload identity service, Vault-backed issuer or managed key
store according to the environment's requirements. [NIST ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) · [NIST ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)

## Deployment phases and gates

| Phase | Configuration | Evidence to advance |
|---|---|---|
| 1. Inventory and baseline | TLS 1.3 classical profile for existing peers. Explicit CA and peer SAN validation. | Current protocol, identities, accepted groups, chain failures, loading behaviour, throughput and tail latency are recorded. |
| 2. Hybrid pilot | A designated service pair uses mandatory `X25519MLKEM768` with the existing ECDSA certificate profile. | Both Envoy access logs show the hybrid group. A classical-only peer, wrong SAN and invalid chain fail. OPA allows only the intended action for the verified SAN. |
| 3. Lifecycle and availability | Short-lived leaves, local CSR generation, least-privilege Vault roles, selected sidecar reload mechanism and revocation feed. | Renewal keeps the service available under load. Failed issuance preserves the prior valid credential. Issuer outage, expiration, revocation and compromised-node isolation are exercised. |
| 4. Signature migration | Trial standalone ML-DSA-65 and RFC 10073 composite authentication using separate trust domains or named profiles. | The CA and both endpoint builds verify chains and TLS signatures with recorded versions. Old trust bundles can be withdrawn without losing control of identity. |
| 5. Enforce and expand | Require the approved hybrid group for each converted path. Remove obsolete trust and monitor rollout errors. | Error budget and policy telemetry are within the agreed bounds. Broad rollout includes fail-closed authorization, tested incident response and operational ownership. |

For the hybrid pilot, record the live Envoy image digest and linked backend,
workload and namespace names, SAN mapping, secret delivery path and port.
Version each algorithm profile and observe actual group negotiation. Do not
automatically enable a classical group on a mandatory hybrid listener.
Where compatibility requires classical traffic during the pilot, give it a
separate, explicitly approved endpoint, workload path and retirement date.
Test larger ClientHello and certificate messages through real network
policies, MTUs and load balancers before promoting the profile.
[RFC 10024 hybrid TLS groups](https://www.rfc-editor.org/rfc/rfc10024.html) · [RFC 10073 composite ML-DSA](https://www.rfc-editor.org/rfc/rfc10073.html)

## Issuance, reload and incident response

Use short-lived workload certificates with dedicated server and client EKUs
and one workload identity per signing role. Stream only public CA material and
the relevant leaf certificate and key to a sidecar. Keep the issuing key out of
the sidecar. Use Vault workload authentication with least-privilege CSR signing
and revocation-reading policies. Keep production issuance roles, trust bundle
rotation, monitoring and incident controls separate from the disposable test.

For Envoy reload, initially prove a filesystem-based SDS secret update or
another team-supported, versioned mechanism. Publish a certificate/key pair as
one generation and watch for the runtime acknowledgement before retiring the
previous key. Preserve the previous currently safe generation through failed
issuance or failed activation. Define a rotation and expiry alert with enough
time for manual recovery. Validate that revised least-privilege access and
post-reload requests use the new public serial. [Envoy secret discovery and rotation](https://www.envoyproxy.io/docs/envoy/latest/configuration/security/secret)

On suspected key compromise, isolate the workload or node using Member 1's
network controls, revoke the credential with the issuer, distribute the
revocation data and drain or terminate sessions that could keep authenticating
with it. Disable resumption or invalidate tickets where the policy requires a
fresh certificate check. Measure detection-to-quarantine, revocation
propagation and closure of already-established sessions. Define a maximum
status age and a fail-closed policy for sensitive services whose feed goes
stale. Coordinate Vault role ownership, alerting and authorization telemetry
with Member 3. Record how expired and retired key material is removed after
all valid consumers have switched.

## Measurements and rollout decisions

Compare fresh TLS 1.3 mTLS handshakes using identical certificate chains,
ciphers, routes, process placement, client concurrency, warm-ups and sample
counts. Record p50/p95/p99 for handshakes and full requests, retransmissions,
TLS record bytes, CPU, memory and failure types. Measure under ordinary
traffic, concurrent rotation and simulated CA outage. Track how long requests
continue to work during rotation and whether revocation is enforced after the
configured propagation window. Define acceptance thresholds with the
infrastructure and security owners before changing defaults.

The [final local benchmark](member2-final-review.md#final-benchmark-evidence)
isolates handshake latency from TCP and application time. It measures local
rotation and CPU cycles. Sidecar resource usage, native memory overhead, fleet
availability and cluster-wide revocation remain to be measured. TLS endpoint
negotiation and policy logs should accompany every benchmark result.

## Controlled Harvest Now, Decrypt Later demonstration

Use only disposable lab credentials and synthetic messages. Start with the
classical and mandatory-hybrid profiles from `benchmarks/handshake/run.py`.
Show that both encrypt the synthetic exchange, then show the negotiated group
and measured TLS record size for each. Explain what a passive observer could
retain, such as the recorded TLS records and public handshake material. Member
3 can label the two runs and show the associated connection evidence.

Explain the hypothetical future risk to classical key establishment and the
independent ML-KEM contribution in the hybrid profile. The demonstration
observes negotiation and resulting traffic. Recovering captured plaintext with
a quantum computer is outside its scope. Keep keys and plaintext off screen and
exclude any live workload traffic from the evidence.
