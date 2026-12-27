# EphemeralML STRIDE Threat Model

- **Version:** 0.3 (draft, handshake review)
- **Date:** 2026-12-23
- **Scope:** End-to-end EphemeralML inference workload — client, enclave, KMS, model storage, receipt chain
- **Audience:** Security reviewers, pilot partners' security teams, compliance auditors, internal developers
- **Status:** Draft for review — not yet covered by formal legal / compliance sign-off

## Relation to other documents

This document complements existing artifacts; it does not supersede them:

| Related doc | What it covers | This doc adds |
|---|---|---|
| `spec/v1/threat-model.md` | AIR v1 receipt format threat model (RATS roles, attestation-token threats) | End-to-end system view, STRIDE decomposition, application-level threats |
| `docs/SECURITY_MODEL.md` | Trust assumptions (what we trust / reduce trust in) | Explicit STRIDE enumeration, per-data-flow threats, residual risk matrix |
| `SECURITY.md` | Vulnerability disclosure process | — |
| `compliance/` crate | HIPAA/SOC 2 control mapping (planned) | Threat-to-control linkage (future work) |
| Internal claim-language guardrails | Marketing / customer-facing wording rules | This doc follows those rules; see claim-safety notes inline |

## 1. System overview

### 1.1 High-level architecture

```
                           Public internet
   ┌───────────┐   TLS    ┌──────────────────────────────────┐
   │  Client   │─────────▶│  gateway-api (public endpoint)   │
   │  (tenant) │          └────────────────┬─────────────────┘
   └─────┬─────┘                           │
         │ verifies                        │ forwarded via
         │ AIR v1 receipt                  │ confidential-ml-transport
         │                                 │ (attested, end-to-end encrypted)
         │                                 ▼
         │                  ┌──────────────────────────────────────┐
         │                  │  Attested Enclave (TEE)               │
         │                  │  ┌────────────────────────────────┐   │
         │                  │  │ enclave: model inference        │   │
         │                  │  │ receipt generator + Ed25519 key │   │
         │                  │  │ session AEAD (ChaCha20-Poly1305)│   │
         │                  │  └────────────────────────────────┘   │
         │                  │  Hardware: SEV-SNP / TDX / Nitro      │
         │                  └─────┬──────────────────┬──────────────┘
         │                        │                  │
         │                        │ GETs             │ attestation-gated
         │                        │ encrypted blob   │ KEK release
         │                        ▼                  ▼
         │                  ┌──────────┐       ┌──────────────┐
         │                  │  Model   │       │  KMS         │
         │                  │  Storage │       │  (attested-  │
         │                  │  (GCS/S3)│       │   only key   │
         │                  └──────────┘       │   release)   │
         │                                     └──────────────┘
         │
         ▼
  ┌──────────────────────┐
  │  Verifier (CLI or    │
  │  hosted API, future) │
  │  Checks receipt +    │
  │  attestation chain   │
  └──────────────────────┘
```

### 1.2 Trust boundaries

| # | Boundary | Enforcement mechanism |
|---|---|---|
| TB-1 | Client machine ↔ public internet | TLS to gateway; TLS is terminated at gateway, re-established inside the attested handshake |
| TB-2 | Gateway ↔ Enclave | `confidential-ml-transport` 3-message handshake with session keys bound to the enclave's attestation. The gateway verifies the enclave; the gateway itself is not attested (RR-13) |
| TB-3 | Enclave memory ↔ Host OS / hypervisor | Hardware TEE memory isolation (SEV-SNP / TDX / Nitro Enclaves) |
| TB-4a (GCP) | Enclave ↔ Google Cloud KMS | HTTPS; WIF token exchange from Cloud Attestation OIDC → WIP-bound DEK release. The identity provider admits only tokens that name the production Confidential Space image, with debugging disabled since boot, on an Intel TDX machine, in this project; the decrypt grant on the key names the container image digest. Neither holds a TDX measurement: Google's attestation service checks the quote, and the policy relies on the claims it signs. |
| TB-4b (AWS) | Enclave ↔ AWS KMS (via host KMS proxy) | NSM-signed attestation document → AWS KMS `Decrypt` with `RecipientInfo`. KMS verifies PCRs against key policy and returns the DEK wrapped to an RSA-2048 ephemeral key embedded in the attestation. Host-side proxy relays the ciphertext only. |
| TB-4c (Azure) | Enclave ↔ Azure Key Vault (planned) | Azure Attestation → AAD token → AKV `release_key`. Full app-layer flow not yet validated end-to-end; transport layer validated 2026-03-15. |
| TB-5 | Enclave ↔ Model Storage | HTTPS + IAM + storage-side encryption at rest; DEK acquired via TB-4a/4b/4c per deployment |
| TB-6 | Client ↔ Verifier (future hosted API) | TLS; verifier never receives plaintext request/response — only hashes from receipt |

### 1.3 Deployment modes

This threat model applies to multi-cloud deployments. Not all mitigations are equally strong in every mode — per §6 residual risks.

| Mode | Status | TEE technology |
|---|---|---|
| GCP Confidential Space (TDX) | **E2E validated** (2026-02-27 evidence) | Intel TDX + Google-maintained CS image + Cloud KMS WIP |
| GCP H100 Confidential Computing | **functional E2E receipt path validated** (2026-02-27 evidence); NVIDIA NRAS appraisement for tested GCP A3 evidence is separate and currently tracked as rejected | Intel TDX host + NVIDIA H100 CC + Google Cloud Attestation |
| AWS Nitro Enclaves | **E2E validated** (2026-02-27 evidence) | AWS Nitro Enclaves, NSM-signed attestation docs |
| Azure SEV-SNP (CPU) | **transport-level pass** (2026-03-15 evidence); full app E2E planned | AMD SEV-SNP + Azure vTPM + HCL report |

## 2. Assets

### 2.1 Primary assets (what attackers want)

| Asset ID | Asset | Sensitivity |
|---|---|---|
| A-01 | Tenant's input prompt / data | Highest — often PHI (healthcare), NPI (finance), privileged (legal) |
| A-02 | Inference output / response | Highest — derived from A-01, equally sensitive |
| A-03 | Model weights | High — vendor IP; depending on contract may be confidential or open |
| A-04 | AIR v1 receipt contents | Medium — signed audit artifact; contents are hashes (not plaintext) but reveal session metadata |
| A-05 | AIR v1 receipt signing key (Ed25519 private) | Highest — compromise lets attacker forge receipts with valid signatures |
| A-06 | Session HPKE + AEAD keys | Highest per session; ephemeral |
| A-07 | Attestation document (chip-signed) | Medium — public-observable but tampering detection is the whole point |
| A-08 | KMS-released data-encryption key | Highest — lives briefly in enclave, decrypts A-03 |

### 2.2 Secondary assets (infrastructure)

| Asset ID | Asset | Sensitivity |
|---|---|---|
| A-09 | Attestation collateral (VCEK, PCK chain, Cloud Attestation token) | Medium; tampering detected by chain verification |
| A-10 | Model manifest (SHA-256 + Ed25519 signature by model publisher) | Medium |
| A-11 | Audit logs (structured tracing output) | Low — redacted; no plaintext |
| A-12 | Telemetry (handshake latency, bench results) | Low |

## 3. Threat actors

| ID | Actor | Capabilities (in scope) |
|---|---|---|
| TA-1 | Passive network attacker | Eavesdrop TLS / transport traffic |
| TA-2 | Active network attacker (MITM) | Inject, modify, drop traffic; serve forged certs |
| TA-3 | Cloud operator (legitimate) | Sees control-plane metadata, billing, can terminate VMs. **Cannot access TEE memory.** |
| TA-4 | Malicious hypervisor / compromised host OS | Hypervisor on the physical host. Within the Confidential Computing threat model — blocked from reading VM memory by hardware. **May** attempt side channels. |
| TA-5 | Rogue insider at EphemeralML operator | Access to deployment pipelines; can push image updates unless gated |
| TA-6 | Compromised client machine | Legitimate tenant's laptop is malware-infected |
| TA-7 | Rogue insider at the model-provider org | Can poison model weights before publication |
| TA-8 | Compromised TEE hardware (known CVE) | BadRAM (CVE-2024-56161), CacheWarp, Heckler, SGAxe-class. Breaks some assumptions. |
| TA-9 | Peer tenant on same physical host | Side-channel attacker (cache, microarchitecture) |
| TA-10 | Nation-state with hardware exfiltration | Out of scope — see §6 residual risks |

### 3.1 Explicitly out of scope

- **Compromise of TEE vendor root keys.** AMD's ARK, Intel's SGX root, AWS Nitro signing CA. If these are compromised, entire chains of trust collapse. We trust the vendor root at the level RFC 9334 describes.
- **Physical access to the cloud data center.** If TA-10 extracts keys via physical attack on a CPU, downstream protocol-level mitigations do not apply.
- **Attacks on the tenant's laptop that exfiltrate the tenant's private data before it ever enters the service.** Out of our control; downstream of TA-6.
- **Denial of service at the infrastructure level** (BGP, DNS, DDoS against cloud providers). Partially covered by gateway rate-limiting (Phase 1 transport hardening) but cloud-layer DDoS is the provider's responsibility.

## 4. Data flows

| DF | From → To | Channel | Primary data | Crosses boundary |
|---|---|---|---|---|
| DF-1 | Client → gateway | HTTPS (TLS 1.3) | Request envelope | TB-1 |
| DF-2 | gateway → Enclave | `confidential-ml-transport` handshake + encrypted frames | Request payload + nonce + pubkey | TB-2 |
| DF-3 (GCP) | Enclave → Google Cloud Attestation | HTTPS | TDX quote → OIDC token | Within cloud provider |
| DF-3 (AWS) | Enclave → NSM (in-enclave device) | ioctl | Request → signed attestation document (COSE_Sign1) | — (internal to enclave + NSM) |
| DF-4 (GCP) | Enclave → Cloud KMS | HTTPS + WIF token | Decrypt request with attested identity | TB-4a |
| DF-4 (AWS) | Enclave → KMS proxy on host → AWS KMS | vsock / HTTPS | `Decrypt` with `RecipientInfo` (attestation doc + RSA pubkey) | TB-4b |
| DF-5 (GCP) | Cloud KMS → Enclave | HTTPS | Unwrapped DEK (TLS only) | TB-4a |
| DF-5 (AWS) | AWS KMS → host → Enclave | HTTPS / vsock | DEK wrapped to enclave's RSA-2048 ephemeral key; unwrapped in-enclave | TB-4b |
| DF-6 | Enclave → Model Storage | HTTPS + IAM | GET encrypted model blob | TB-5 |
| DF-7 | Enclave → Enclave (inference) | in-process | Plaintext input → model → plaintext output | — (internal to TEE) |
| DF-8 | Enclave → Client | `confidential-ml-transport` encrypted frame | Response + AIR v1 receipt | TB-2, TB-1 |
| DF-9 | Client → Verifier (CLI or hosted) | out-of-band / TLS | Receipt + attestation artifacts | TB-6 |

## 5. STRIDE analysis

Each row: **(Asset or DF) × STRIDE category × Specific threat × Mitigation × Status**.

### 5.1 Per-asset STRIDE

| ID | Asset | STRIDE | Threat | Mitigation | Status |
|---|---|---|---|---|---|
| T-01 | A-01 input | **S**poofing | Attacker impersonates a legitimate tenant, sends request as if from another | A non-loopback gateway fails closed unless a shared bearer token (`EPHEMERALML_API_KEY`) is configured or the operator sets the explicit development-only insecure override. Tokens are compared in constant time. This is **not** per-tenant auth — all holders remain indistinguishable to the gateway. | **partial** — shared-token control; per-tenant identity remains deployment-dependent. See RR-11. |
| T-02 | A-01 input | **T**ampering | MITM modifies input in transit | `confidential-ml-transport` AEAD (ChaCha20-Poly1305) with per-session key; attestation-bound; input hash in receipt | **mitigated** |
| T-03 | A-01 input | **I**nformation disclosure | Hypervisor reads plaintext input from enclave memory | TEE memory isolation (hardware). Verified by attestation chain. | **mitigated in-model** (TB-3). Residual: hardware CVEs (TA-8). |
| T-04 | A-01 input | **R**epudiation | Tenant denies sending the input | Receipt carries SHA-256 of the request body that reached the enclave. This proves *some* request reached the enclave and was served, but does **not** cryptographically bind the request to a specific external tenant identity — the gateway bearer token (when present) is a shared secret, and the transport-layer pubkey in REPORT_DATA is the gateway-side transport application's key, not the end-user's. Attestation-layer non-repudiation of the end caller is **not established today**. See RR-08. | **not mitigated for external tenant identity**; partial (enclave receives + processes a well-formed request) |
| T-05 | A-01 input | **I**nformation disclosure | Enclave logs contain plaintext prompts | Structured logging redacts fields; explicit deny-list of input/output logging at `tracing::debug` level | **mitigated** (code audit 2026-03; see `audit.rs`) |
| T-06 | A-02 output | **T**ampering | Host modifies model output before it leaves enclave | Output hash included in receipt; receipt signed by enclave-resident Ed25519 key; tampered output → hash mismatch when client verifies | **mitigated** |
| T-07 | A-02 output | **I**nformation disclosure | Attacker intercepts response on wire | Same AEAD as T-02 | **mitigated** |
| T-08 | A-03 model weights | **T**ampering | Compromised storage serves altered weights | Model manifest with SHA-256 + publisher's Ed25519 signature; enclave verifies before loading; hash in AIR v1 receipt as `model_hash` claim | **mitigated** |
| T-09 | A-03 model weights | **I**nformation disclosure | Cloud operator exfiltrates decrypted model from enclave memory | Decryption happens in-enclave; memory isolated by TEE. Keys released only after attestation. | **mitigated in-model** (TB-3, TB-4). Residual: TA-8, TA-9. |
| T-10 | A-04 receipt | **T**ampering | Attacker modifies claims between enclave and client | COSE_Sign1 wrapping; signature covers full CWT claimset; any byte change → signature invalid | **mitigated** |
| T-11 | A-04 receipt | **R**epudiation | Enclave operator denies producing a specific receipt | Ed25519 signature binds receipt to a key committed in attestation evidence | **mitigated** |
| T-12 | A-05 signing key | **I**nformation disclosure | Operator extracts Ed25519 key from enclave | Key generated inside enclave on boot; `zeroize` on shutdown; never persisted to disk. Attacker needs hardware TEE compromise. | **mitigated in-model** (TB-3). Residual: TA-8. |
| T-13 | A-05 signing key | **E**levation of privilege | Rogue image shipped that leaks the key | CI-signed image + manifest; attestation evidence includes image measurement (MRTD / PCR / userData); verifier policy must pin expected measurements for deployment approval | **partially mitigated** — production verifier paths reject evaluation mode and require explicit measurement policy for strongest `tee_provenance`; deployments must supply the expected measurement/PCR policy. |
| T-14 | A-06 session keys | **I**nformation disclosure | Session keys leak | Ephemeral per handshake; transport v0.6 has Phase 2+ session key zeroization (SEC-705); forward secrecy via ephemeral X25519 | **mitigated** |
| T-15 | A-07 attestation doc | **T**ampering | Attacker forges attestation document claiming a patched TCB | Chain verification with vendor root + TCB binding where implemented (for example SEV-SNP VCEK extensions and TDX DCAP collateral checks) | **mitigated for supported CPU TEE verifiers**; GPU vendor appraisement is tracked separately from AIR receipt verification. |
| T-16 | A-07 attestation doc | **R**eplay | Old attestation reused in new session | The gateway sends a fresh random nonce in its first message. The enclave's evidence has to carry that nonce, and the gateway compares it with the one it generated. Needs handshake protocol version 5 (`confidential-ml-transport` 0.7 or later). Before that the enclave attested a nonce of its own, and only the signed time in the evidence limited its age: 5 minutes for a Nitro document in the gateway's secure worker channel and in the host, one hour for a Confidential Space token (the lifetime of the tokens in our deployments; the client's own limit on a token's age is 2 hours). The client library applied no time limit to a Nitro document; there only the validity of the document's certificates limited its age. These limits still apply. A raw TDX quote carries no time at all. | **mitigated** for the enclave's evidence; evidence that a connecting peer sends is not covered (RR-13) |
| T-17 (GCP) | A-08 KEK | **I**nformation disclosure | Cloud KMS releases key to attacker's workload | KMS policy binds to CS attestation claims (the production Confidential Space image without debug, the Intel TDX hardware model, this project, and the container image digest; no TDX measurement); WIP/WIF token exchange enforces at Google-side; DEK travels over HTTPS to the Confidential Space workload | **mitigated for the configured `gcs-kms` path** — CPU TDX path validated; GPU flows require the same policy discipline and do not imply NVIDIA NRAS acceptance. |
| T-17 (AWS) | A-08 KEK | **I**nformation disclosure | AWS KMS releases key to attacker's workload | `Decrypt` with `RecipientInfo`: KMS verifies NSM attestation doc matches key policy (PCR0/PCR1/PCR2) and wraps DEK to the RSA-2048 ephemeral pubkey embedded in that specific attestation doc. Only the attested enclave holds the matching private key. | **mitigated** — E2E validated (AWS Nitro 2026-02-27 evidence) |
| T-17 (Azure) | A-08 KEK | **I**nformation disclosure | Azure Key Vault releases key to attacker's workload | AAD token issuance bound to Azure Attestation; AKV `release_key` policy pins attestation claims. Full app-layer E2E not yet validated; transport layer passes. | **planned** — defer to pilot E2E validation on Azure |
| T-18 | All | **D**enial of service | Attacker floods gateway with attestation-triggering requests | Per-IP sliding-window rate limit + concurrency semaphore (transport v0.5.0). Exhaustion risk: TEE enclaves are memory-constrained; oversubscription degrades gracefully | **partially mitigated** — rate limiting present; load-shedding policy under review |
| T-19 (GCP) | A-08 KEK | **I**nformation disclosure | A client, or somebody who reads the handshake, takes the attestation token that the workload shows to its clients and exchanges it for access to the key | The Launcher token shown to clients carries an audience of its own (`ephemeralml-transport:` followed by the pool audience). The token that is exchanged for key access carries the pool audience and does not leave the workload. The provider created by `setup_kms.sh` accepts the pool audience only, and the client accepts no token with another audience in the handshake. Up to 0.2.9 both tokens carried the pool audience, and whoever could reach the port and read the wrapped key in the model bucket could decrypt it. | **mitigated since 0.3.0** — on 2026-12-27 Google's token service exchanged the handshake token of a server from before the change and refused the one of a server with it. A provider whose audience list an operator extends by hand is not covered. |

### 5.2 Per-data-flow STRIDE

| ID | DF | STRIDE | Threat | Mitigation | Status |
|---|---|---|---|---|---|
| D-01 | DF-2 | Spoofing (enclave) | Attacker stands up a fake non-TEE server and serves attestation from a real TEE elsewhere (relay) | The evidence commits to the enclave's ephemeral handshake key, and only the holder of its private half can complete the handshake. A relay can pass the messages on, but it can neither read nor change them. What the gateway learns is which code answers, not which machine: another enclave that runs the approved image is accepted as well. | **mitigated** for code identity; **machine identity is not established** (§7, RR-14) |
| D-02 | DF-2 | Spoofing (client) | Server-side denial: attacker requests attestation but has not proven they hold a valid session key | 3-message mutual handshake: server completes DH before responding with payload; failed key-confirmation in Msg3 aborts session | **mitigated** |
| D-03 | DF-2 | Tampering | Downgrade to weaker cipher | Single cipher suite (ChaCha20-Poly1305 + X25519 HPKE); no negotiation | **mitigated** by design |
| D-04 | DF-3 | Tampering | Hypervisor intercepts attestation quote request | Quote is signed by TEE firmware; untrusted hypervisor cannot modify without detection at verifier | **mitigated** |
| D-05 (GCP) | DF-4 (GCP) | Spoofing | Attacker presents forged attestation to Cloud Attestation / KMS | Google Cloud Attestation validates TDX quote against Intel roots + Google-maintained CS image measurements; via WIP the KMS policy pins the claims that Google signs: the production Confidential Space image without debug, the Intel TDX hardware model, this project and the container image digest | **mitigated** — GCP path |
| D-05 (AWS) | DF-4 (AWS) | Spoofing | Attacker presents forged attestation document to AWS KMS | NSM signs with AWS Nitro root; KMS verifies chain and key-policy PCR conditions before accepting `RecipientInfo` call | **mitigated** — AWS path |
| D-06 | DF-5 | Information disclosure | KMS returns key over unencrypted channel | HTTPS mutual TLS; KEK arrives wrapped where provider supports it | **mitigated** |
| D-07 | DF-6 | Tampering | Storage returns tampered model blob | Enclave verifies SHA-256 + Ed25519 manifest signature before use | **mitigated** |
| D-08 | DF-8 | Information disclosure | Response intercepted on wire | Same AEAD as DF-2 | **mitigated** |
| D-09 | DF-9 | Tampering | Attacker replaces client's local receipt with a forged one | Receipt signed by enclave Ed25519 key committed in attestation; verifier re-validates signature independently | **mitigated** |

## 6. Residual risks (honest accounting)

These are risks the current design cannot fully eliminate. Each is accepted, documented, and explained to pilot partners.

| RR-ID | Risk | Mitigation today | Compensating controls |
|---|---|---|---|
| RR-01 | Hardware TEE vulnerabilities (BadRAM, CacheWarp, Heckler, future unknowns) | TCB binding (F1 / BadRAM remediation); fast re-attestation on firmware updates | Subscribe to AMD / Intel / AWS security bulletins; enforce minimum TCB version per deployment; don't re-use keys across firmware versions |
| RR-02 | Side-channel attacks from peer tenants on same host (TA-9) | Vendor TEE isolation (AMD SEV-SNP PSP, Intel TDX SEAM) | Physical isolation via dedicated cloud SKUs where available; SINGLE_SOCKET policy for SEV-SNP deployments |
| RR-03 | Compromise of vendor root keys (TEE CA) | None — this is a trust base | Independent observability: evidence published to tamper-evident log (future). Would detect widespread issuance of anomalous quotes. |
| RR-04 | KMS-provider insider compromise releases keys without enclave being attested | KMS policy bound to attestation claims; audit logs on KMS side | Key policy reviewed per deployment; least-privilege IAM; alerting on unusual key-release patterns |
| RR-05 | Supply-chain attack on EphemeralML container image | CI-signed image; measurement in attestation; client-side measurement pinning (when enabled) | SBOM; reproducible builds (planned); signed container registry |
| RR-06 | No cryptographic proof of data deletion after session ends | Session keys zeroized; ephemeral memory cleared on shutdown; TEE memory is encrypted at rest (per vendor) | **Do not claim** "cryptographic proof of deletion" (C-102 in claim-language-guardrails). Wording: "session keys zeroized; processing is short-lived." |
| RR-07 | Availability of TEE-backed compute at scale | Rate limiting, concurrency caps | Capacity planning per pilot; graceful degradation to rejection (not to fallback non-TEE processing) |
| RR-08 | Non-repudiation of the caller is NOT established at the attestation layer | Receipt binds the SHA-256 of the request body that reached the enclave. There is no cryptographic binding of that body to a specific external tenant identity. The transport-layer pubkey attested in REPORT_DATA belongs to the gateway-side transport app (a trusted component), not the end user. | Deployments requiring per-tenant non-repudiation must layer upstream auth (e.g., mTLS at the gateway, signed request metadata from the tenant). Roadmap item: extend receipt claims to include a caller-identity claim when an authenticated upstream is present. |
| RR-11 | Gateway auth is a shared bearer token | `EPHEMERALML_API_KEY` is required for non-loopback listeners unless an explicit insecure development override is set; comparison is constant-time. All token holders are still indistinguishable. | Upstream auth proxy per deployment; token rotation policy per pilot. Per-tenant identity at the gateway layer is a product roadmap item, not a current control. Do not claim multi-tenant isolation at this layer without it. |
| RR-12 | A remote OpenAI-compatible gateway is a plaintext trust boundary | The gateway parses prompts before constructing the attested SecureChannel request. Local-proxy defaults bind to loopback, require preflight, and non-loopback unauthenticated binds fail closed. | Run `cyntrisec-proxy` on the customer side for the strongest boundary; use TLS and a trusted authorization proxy if intentionally deploying the HTTP gateway remotely. Do not claim that a remote plaintext-terminating gateway is invisible to its host operator. |
| RR-09 | An attestation chain can be valid today but a retroactive vuln disclosure invalidates the TCB state the receipt attests to | Receipt captures TCB version; verifier can re-evaluate against current advisories | Publish "advisories page" with TCB version → CVE mapping; encourage re-verification cadence for long-retained receipts |
| RR-10 | Model published by a compromised model provider (TA-7) | Manifest signature pinned to a specific publisher Ed25519 key | Key rotation story + publisher revocation list needed (not yet implemented) |
| RR-13 | The enclave does not learn who connects to it. Gateways and orchestrators are not attested. A connecting peer may send evidence of its own, but it chooses the nonce in it, so the evidence does not show when it was made. In direct mode the server also talks to one client at a time, so whoever reaches its port can keep the others waiting. | The server modes for gateways accept every client that completes the handshake and rely on nothing in its evidence | Restrict who can reach the enclave's port. Do not treat the attestation of a connecting peer as proof that the peer is in that state now. |
| RR-14 | The gateway cannot tell which machine answered. Whoever controls the network can lead it to another machine, and the gateway accepts that machine if it runs the approved image. | Measurement policy: only approved code is accepted, on whichever machine | On Confidential Space the client can pin the project and the zone. The measurement policy for AWS covers PCR0, PCR1 and PCR2, which describe the image, not the machine. Do not promise a customer that a *particular* enclave served a request on the strength of the handshake alone. |

## 7. Channel binding analysis (non-TLS)

EphemeralML's channel is `confidential-ml-transport`, not TLS. We do not use `draft-fossati-tls-attestation` or `draft-interoperable-ra-tls`. This section says what a gateway knows about its peer after the handshake, what it does not know, and how far that has been checked. The questions are the ones that Sardar, Moustafa, and Aura put to attested TLS in *"Identity Crisis in Confidential Computing"* (ACM AsiaCCS 2026).

### What the gateway knows

1. **Which code answers.** The evidence is signed under the TEE vendor's root, and its measurements match the gateway's policy.
2. **That the session is with that code.** There is one key per session: the enclave's ephemeral X25519 key, used for the key agreement and committed in the evidence. Nobody else can complete the handshake with this evidence.
3. **That the evidence was made for this session.** It carries the random nonce from the gateway's first message (T-16).

### What the gateway does not know

1. **Which machine answers.** Nothing in the handshake names a machine: there is no certificate and no long-term key. Version 0.2 of this document argued that having one key per session removes the diversion attacks that were found in attested TLS. That went too far. It rules out a mix-up between two keys of one server, but not diversion to another genuine machine that runs the same image (RR-14). Where any enclave of a fleet may serve a request, this is how the system is meant to work. It is not enough where a particular enclave is promised.
2. **Whether every machine is sound.** The gateway trusts the vendor's root and the measurements. If the attestation key of a single machine leaks (TA-8), whoever holds it can pose as an enclave towards any gateway.

What the enclave knows about its peers is in RR-13.

### How this was checked

- **Formal model, our own.** In August 2026 we modelled the handshake in ProVerif, with several machines, an attacker who controls the network, and the leak of a machine's attestation key. For the handshake as it is now, with the gateway's nonce in the enclave's evidence, the model confirms points 1 and 3 of what the gateway knows and both points of what it does not know. Point 2 was confirmed for the handshake before that change, in a run without a leaked key. The model has limits: it describes the design and not the code, it leaves out the evidence of the connecting peer, and it treats the cryptography as perfect. It is not published, and nobody outside has reviewed it.
- **Tests.** The tests of `confidential-ml-transport` check that a gateway refuses evidence from another session, evidence with a nonce of the responder's own choice, and its own first message sent back to it.

### Status and pending work

- **External review** of the design and the model by at least one independent cryptographer (potentially Sardar's group, per CCC Attestation SIG collaboration). Until then this section is our own analysis and should be cited as such.
- **Machine identity** would need a certified long-term key per machine and a signature with it in the handshake. Not planned until a deployment needs it.

## 8. HIPAA §164.312 preliminary mapping

Preliminary — full mapping requires legal / compliance review before use in customer-facing material. Claim language should tie compliance statements to control mapping, not guarantees.

| HIPAA Control | Relevant EphemeralML mechanism | Threat IDs covered |
|---|---|---|
| §164.312(a) Access control | TEE isolation (TB-3); WIP-bound KMS (TB-4); gateway auth | T-03, T-09, T-17, D-05 |
| §164.312(b) Audit controls | AIR v1 receipt chain; structured tracing (`tracing`, `audit.rs`) | T-04, T-11, all |
| §164.312(c) Integrity | Receipt signature; model hash; request/response hashes in receipt | T-02, T-06, T-08, T-10, D-09 |
| §164.312(e) Transmission security | `confidential-ml-transport` AEAD; attestation-bound keys | T-02, T-07, T-14, D-03, D-08 |

## 9. Open questions / review items

- [ ] **RR-08** — should we require client-side request signing in a future protocol version? Product decision.
- [ ] **RR-10** — what's the model-publisher revocation story? Needed before customer publishes sensitive models through us.
- [ ] **T-13** — deployment profiles must keep expected measurement/PCR policy explicit; do not present `air_local` as deployment approval.
- [ ] **T-18** — load-shedding policy: when the enclave pool is saturated, do we reject with attestation still, or fail open with explicit non-attested fallback? Fail-closed by default; explicit opt-in for non-attested. Needs docs.
- [ ] **§7** — external review of the handshake design and of our formal model.
- [ ] **RR-14** — will any deployment promise a particular enclave? If so, the handshake needs a machine identity. Product decision.
- [ ] **§8 HIPAA mapping** — legal review before customer-facing use.
- [ ] Azure SEV-SNP full app E2E — currently only transport-level. Blocked on pilot demand; not on technical gap.

## 10. Review cadence

- **Last review:** 2026-12-23. **Next review:** upon any of:
  - New vendor security bulletin affecting any supported TEE
  - Change to handshake protocol (major version bump of `confidential-ml-transport`)
  - New threat actor category observed in real deployments
  - AIR v1 spec revision
- **Reviewers:** founder, external security consultant (pre-pilot), pilot partner security team (during pilot)

## 11. Document change log

| Version | Date | Change | Author |
|---|---|---|---|
| 0.1 | 2026-04-13 | Initial STRIDE decomposition; complements existing `SECURITY_MODEL.md` and `spec/v1/threat-model.md` | founder (drafted with assistance) |
| 0.2 | 2026-04-13 | Review-1 corrections: T-01 downgraded (gateway auth is a single shared bearer token, not per-tenant); T-04 rewritten to match RR-08 (no attestation-layer non-repudiation of external caller); TB-4 + DF-3/4/5 + T-17 + D-05 split per provider (GCP WIP ≠ AWS RecipientInfo ≠ Azure AAD-AKV); D-01 and §7 reframed as bounded design arguments pending formal analysis; added RR-11 (shared bearer token). Asset numbering continuous A-01..A-12. | founder (drafted with assistance) |
| 0.3 | 2026-12-23 | Handshake review, after a formal model of our own and the move to handshake protocol version 5: T-16 now says what the nonce check covers and since which version; D-01 and §7 separate code identity (established) from machine identity (not established) and withdraw the claim about diversion attacks; added RR-13 (connecting peers) and RR-14 (machine identity); TB-2 says that the gateway is not attested. TB-4a, T-17 (GCP) and D-05 (GCP) said that the Google key policy pins TDX measurements; it pins claims of the signed token, and they now list them. Added T-19 (GCP): the token that the workload shows to its clients must not be good for key release. | founder (drafted with assistance) |

## 12. References

- `docs/SECURITY_MODEL.md` — upstream trust-model doc this builds on
- `spec/v1/threat-model.md` — AIR v1 receipt-format threat model
- `references/amd-sev-snp-audit-2026-04-12/findings.md` — SEV-SNP verifier audit + hardware validation
- Internal claim-language guardrails — wording rules for customer-facing statements
- IETF RFC 9334 — RATS architecture (roles, terminology)
- Sardar, Moustafa, Aura — *Identity Crisis in Confidential Computing: Formal Analysis of Attested TLS* — ACM AsiaCCS 2026 (source of the questions in §7)
- AMD Security Bulletin SB-3019 / CVE-2024-56161 (BadRAM) — informs T-15 / RR-01
