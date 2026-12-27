# Post-Quantum Zero-Trust Microsegmentation Mesh

## Project Overview

An enterprise-level cybersecurity project implementing
a hybrid Post-Quantum Cryptography (PQC) framework
within a Zero-Trust Kubernetes cloud architecture.

The system can also combine multiple classical cryptography and
post-quantum algorithms to provide secure service-to-service
communication, authentication, and network microsegmentation.

## Key Objectives

- Implementing a hybrid ECDH and ML-KEM key exchange.
- Deploying a Kubernetes Zero-Trust architecture.
- Implementing hybrid post-quantum mTLS.
- Configuring Envoy service mesh.
- Integrate Open Policy Agent (OPA).
- Implementing centralized secrets management using a Vault.
- Developing an automated key rotation.
- Building a real-time security monitoring.
- Evaluating cryptographic handshake performance.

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
Changes are integrated into the main branch through Pull Requests after reviewd and testing the code.

