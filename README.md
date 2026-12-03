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


## Member 2 Weeks 1–2

The Windows lab verifies hybrid key establishment, ECDSA and ML-DSA certificate
issuance, and classical and hybrid TLS 1.3 mutual authentication. The guide covers
setup, tests, measured handshake results, the viva demonstration and the
outstanding team integration work.
[Member 2 implementation and validation](docs/member2-week1-week2.md)
