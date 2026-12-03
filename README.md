# Post-Quantum Zero-Trust Microsegmentation Mesh

## Project Overview

An enterprise-level cybersecurity project implementing
a hybrid Post-Quantum Cryptography (PQC) framework
within a Zero-Trust Kubernetes cloud architecture.

The system combines classical cryptography and
post-quantum algorithms to provide secure service-to-service
communication, authentication, and network microsegmentation.

## Key Objectives

- Implement hybrid ECDH and ML-KEM key exchange.
- Deploy a Kubernetes Zero-Trust architecture.
- Implement hybrid post-quantum mTLS.
- Configure Envoy service mesh.
- Integrate Open Policy Agent (OPA).
- Implement centralized secrets management using Vault.
- Develop automated key rotation.
- Build real-time security monitoring.
- Evaluate cryptographic handshake performance.

## Technology Stack

- Python
- Docker
- Kubernetes
- Calico
- Envoy Proxy
- ECDH
- ML-KEM
- TLS 1.3
- OpenSSL
- Open Policy Agent
- HashiCorp Vault
- Prometheus
- Grafana

## Project Duration

4 Weeks

## Team Structure

| Member | Responsibility |
|---|---|
| Member 1 | Kubernetes Infrastructure and Networking |
| Member 2 | Post-Quantum Cryptography and PKI |
| Member 3 | Security Policies, Vault and Monitoring |

## Repository Structure

- infrastructure/ - Infrastructure configuration
- kubernetes/ - Kubernetes resources
- network/ - Network segmentation
- envoy/ - Service mesh configuration
- crypto/ - Cryptographic implementation
- pki/ - Certificate authority and PKI
- policy/ - OPA policies
- vault/ - Secrets management
- monitoring/ - Monitoring and dashboards
- benchmarks/ - Performance testing
- simulation/ - Attack simulations
- tests/ - Automated tests
- docs/ - Project documentation

## Development

Each member works on an individually assigned Git branch.
Changes are integrated into the main branch through
Pull Requests after review and testing.


## Member 2 final review

The Windows lab verifies hybrid key establishment, ECDSA and ML-DSA certificates,
TLS 1.3 mutual authentication, certificate rotation, and Vault PKI signing and
revocation. The final review guide covers the demonstration, benchmark evidence,
and the Envoy and Kind integration still to be verified.

Run the short demonstration from the checkout with Python 3.13 and native
OpenSSL 3.5 or newer available.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/demo.ps1 -Short
```

- [Final review and viva guide](docs/member2-final-review.md)
- [Week 1–2 implementation and benchmark baseline](docs/member2-week1-week2.md)
- [Enterprise PQC migration roadmap](docs/migration-roadmap.md)
