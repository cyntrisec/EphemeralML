# Cyntrisec / EphemeralML Quick Start

## Current Customer Pilot

The current customer-facing proof path is the AWS BYOC pilot stack, not the older GitHub `releases/latest` installer.

- Canonical runbook: [`docs/pilot-deployment-runbook.md`](docs/pilot-deployment-runbook.md)
- Sample receipt verification without AWS: [`examples/sample-receipt/README.md`](examples/sample-receipt/README.md)
- Current AWS demo model: bundled MiniLM embeddings for stable first-release measurements
- Customer-facing verifier command: `cyntrisec-verify`

Do not use a `curl .../releases/latest/download/install.sh | bash` flow for the Cluster A pilot. The AWS BYOC path is distributed through signed OCI artifacts plus the signed CloudFormation template described in the runbook.

## Verify a Sample Receipt

Requires `jq` and `xxd`.

```bash
VECTOR=spec/v1/vectors/valid/v1-nitro-no-nonce.json
jq -r .receipt_hex "$VECTOR" | xxd -r -p > /tmp/cyntrisec-air-v1.cbor
PUBLIC_KEY="$(jq -r .public_key_hex "$VECTOR")"
cargo run -p ephemeral-ml-client --bin cyntrisec-verify -- \
  /tmp/cyntrisec-air-v1.cbor \
  --public-key "$PUBLIC_KEY" \
  --expected-model minilm-l6-v2 \
  --expected-security-mode production \
  --max-age 0
```

The sample is an AIR v1 conformance vector. It proves the receipt verifier path without requiring an AWS account. A full Cluster A bundle sample will be published from the real-AWS smoke run.

## 5-Minute Local Demo

```bash
git clone https://github.com/cyntrisec/EphemeralML && cd EphemeralML
bash scripts/demo.sh
```

This builds everything in mock mode, loads MiniLM-L6-v2 (22.7M params), runs inference, and returns a signed receipt. It is a local mock-mode proof path, not real hardware attestation.

## Advanced: GCP GPU Deployment

Run this inside a clone of the repository. The `ephemeralml gcp` commands run the project's scripts, and some of those build the container image and the tools from the sources. The programs of a release archive alone are not enough for them: outside a clone they stop and say so.

```bash
# Via CLI (recommended):
ephemeralml gcp e2e --project your-project

# Or via script:
export EPHEMERALML_GCP_PROJECT=your-project
bash scripts/gcp/mvp_gpu_e2e.sh --project $EPHEMERALML_GCP_PROJECT
```

This is an advanced multi-cloud validation path, not the current AWS BYOC pilot. It runs the complete 10-step golden path: KMS setup, model packaging, GPU deployment (a3-highgpu-1g + H100 CC), inference, receipt verification, compliance bundle, negative tests, and teardown. Add `--cpu-only` for c3-standard-4 (no GPU).

The run has its own KMS key (`model-dek-e2e`) and its own model path (`models/e2e-minilm`). That key is open to every container image that passes the provider condition, because the image is built during the run. That is acceptable for the public test model, which the run packages by default; do not point the run at a model that has to stay private (`--model-dir`). Who may use the default key `model-dek` is not changed. The run does replace the instance that `deploy` manages (`ephemeralml-gpu`, or `ephemeralml-cvm` with `--cpu-only`) and deletes it at the end.

GPU note: the AIR receipt path verifies the EphemeralML/TDX/Confidential Space evidence. NVIDIA NRAS/vendor appraisement for tested GCP A3 evidence is a separate chain and is not implied by a green AIR receipt.

---

## Prerequisites

> **Tip**: Run `ephemeralml gcp doctor` (or `bash scripts/doctor.sh`) to validate your environment before getting started.

1. **Install Rust**: Visit [rustup.rs](https://rustup.rs/) and follow the installation instructions.
2. **AWS CLI & Nitro CLI**: (For AWS production) Required to build EIF and run on Nitro instances.
3. **gcloud CLI**: (For GCP production) Required for Confidential Space deployment on c3-standard-4 TDX CVMs.
4. **CUDA 12.2**: (For GPU builds only) Must use CUDA 12.2 — GCP Confidential Space GPU ships driver 535.x which does not support CUDA 12.6+.

## Building the Project

> **Local disk tip**: for everyday local work, prefer `bash scripts/cargo-local.sh <cargo args>`. It writes build output to `/tmp/ephemeralml-target` instead of `./target`, which keeps the checkout much smaller.

### Mock Mode (Local Development)
```bash
bash scripts/cargo-local.sh build --features mock
```

### Production Mode (AWS Nitro Enclaves)
```bash
bash scripts/cargo-local.sh build --no-default-features --features production
```

### GCP Mode (Confidential Space / TDX)
```bash
bash scripts/cargo-local.sh build --no-default-features --features gcp -p ephemeral-ml-enclave
bash scripts/cargo-local.sh build --no-default-features --features gcp -p ephemeral-ml-client
```

### GCP GPU Mode (Confidential Space / TDX + H100 CC)
```bash
# Build via Dockerfile.gpu (recommended — pins CUDA 12.2.2)
docker build -f Dockerfile.gpu -t ephemeral-ml-gpu .

# Or build locally (requires CUDA 12.2 toolkit)
bash scripts/cargo-local.sh build --release --no-default-features --features gcp,cuda -p ephemeral-ml-enclave
```

## Running the Demo

### One-command demo
```bash
bash scripts/demo.sh
```

This will:
1. Ensure MiniLM-L6-v2 model weights are present (symlinks or downloads from HuggingFace)
2. Build the local mock binaries in release mode
3. Start the local inference server in direct mock mode
4. Run inference via the CLI and save a signed receipt
5. Verify the receipt and demonstrate tamper detection

### Manual Mode

```bash
bash scripts/demo.sh up
bash scripts/demo.sh infer
bash scripts/demo.sh verify
bash scripts/demo.sh tamper
bash scripts/demo.sh down
```

### Advanced Manual Mode

**Terminal 1 — Start local mock server:**
```bash
bash scripts/cargo-local.sh run --release --features mock --bin ephemeral-ml-enclave -- \
    --model-dir test_assets/minilm --model-id stage-0 --direct
```

**Terminal 2 — Run CLI inference:**
```bash
bash scripts/cargo-local.sh run --release --features mock --bin ephemeralml -- \
    infer --addr 127.0.0.1:9000 --text "Patient presents with acute respiratory distress." \
    --receipt demo-receipt.json
```

### Expected Output

- Local mock server starts successfully
- Inference completes and returns model output
- A signed receipt is saved
- Receipt verification passes
- Tampering is detected as invalid
- Note: local mock mode does not provide real TEE attestation

## Production Mode (GCP)

> For the complete 10-step golden path, see [`docs/PRODUCTION_GCP.md`](docs/PRODUCTION_GCP.md).

### Deploy with KMS-Gated Model (Recommended)

The model key is released to one container image, named by its digest, so the
image has to exist before the key is set up. Step 2 builds and pushes it.

**Via CLI (recommended):**
```bash
# 1. Initialize config + setup infrastructure
ephemeralml gcp init --project my-project
ephemeralml gcp setup --project my-project

# 2. Build and push the container image, then read its digest.
#    This first start runs the built-in test model and needs no key.
ephemeralml gcp deploy --model-source local --tag v1
IMAGE_DIGEST="$(gcloud artifacts docker images describe \
    us-docker.pkg.dev/my-project/ephemeralml/enclave:v1 \
    --format='value(image_summary.digest)')"

# 3. Key, identity pool and bucket: decrypt only for that image
ephemeralml gcp setup-kms --project my-project --image-digest "$IMAGE_DIGEST"
# ^ Auto-persists KMS_KEY, WIP_AUDIENCE, BUCKET to .env.gcp

# 4. Package model (encrypts, signs manifest, uploads to GCS)
#    The --model-id here flows into the signed manifest and into inference receipts.
ephemeralml gcp package-model --model-dir test_assets/minilm \
    --model-id minilm-l6-v2 --model-version v1.0.0

# 5. Start the same image with the KMS-gated model (KMS/WIP values loaded from .env.gcp)
ephemeralml gcp deploy --skip-build --tag v1 \
    --model-source gcs-kms \
    --model-hash "$EXPECTED_MODEL_HASH"
```

**Via scripts** (fallback):
```bash
bash scripts/init_gcp.sh
bash scripts/gcp/setup.sh
bash scripts/gcp/deploy.sh --model-source local --tag v1
IMAGE_DIGEST="$(gcloud artifacts docker images describe \
    us-docker.pkg.dev/my-project/ephemeralml/enclave:v1 \
    --format='value(image_summary.digest)')"
bash scripts/gcp/setup_kms.sh my-project us-central1 "$IMAGE_DIGEST"
# Run the three "export GCP_..." lines that setup_kms.sh prints at the end.
bash scripts/gcp/package_model.sh test_assets/minilm models/minilm \
    --model-id minilm-l6-v2 --version v1.0.0
bash scripts/gcp/deploy.sh --skip-build --tag v1 \
    --model-source gcs-kms \
    --kms-key "$GCP_KMS_KEY" \
    --wip-audience "$GCP_WIP_AUDIENCE" \
    --model-hash "$EXPECTED_MODEL_HASH"
```

### Deploy GPU (a3-highgpu-1g + H100 CC)

```bash
# 1. Build GPU container (CUDA 12.2 — required for CS driver 535.x)
docker build -f Dockerfile.gpu -t ephemeral-ml-gpu .

# 2. Tag and push to Artifact Registry
docker tag ephemeral-ml-gpu "$REGION-docker.pkg.dev/$PROJECT/ephemeralml/ephemeral-ml-gpu:latest"
docker push "$REGION-docker.pkg.dev/$PROJECT/ephemeralml/ephemeral-ml-gpu:latest"

# 3. Deploy with GPU flag
ephemeralml gcp deploy --gpu --model-source gcs --model-format gguf
# Or: bash scripts/gcp/deploy.sh --gpu --model-source gcs --model-format gguf
```

Boot timeline: ~3.5 min (image pull -> cos-gpu-installer -> model fetch from GCS).

Expected output with Llama 3 8B Q4_K_M (4.6GB GGUF):
- 50 tokens generated in ~12s (241ms/token)
- TDX/Confidential Space evidence with Google-reported `nvidia_gpu.cc_mode: ON`
- Ed25519-signed receipt returned to client

**CUDA version warning**: Confidential Space GPU uses cos-gpu-installer v2.5.3 which installs driver 535.247.01. This driver supports CUDA <= 12.2 only. Using CUDA 12.6+ produces `CUDA_ERROR_UNSUPPORTED_PTX_VERSION`. Always use `nvidia/cuda:12.2.2-devel-ubuntu22.04` as the base image.

## Production Mode (AWS)

See [`docs/pilot-deployment-runbook.md`](docs/pilot-deployment-runbook.md) for deploying on AWS Nitro Enclaves. `infra/hello-enclave/HELLO_ENCLAVE_RUNBOOK.md` is only a hello-world that proves the enclave launch loop (boot, build, launch, vsock ping).

## Security Defaults (Fail-Closed)

EphemeralML defaults to **fail-closed** for all security-sensitive settings. Production deployments require real attestation; dev-only overrides must be explicitly opted in.

| Setting | Default | Dev override | What it controls |
|---------|---------|-------------|-----------------|
| Raw-TDX MRTD peer pinning | Required (`EPHEMERALML_EXPECTED_MRTD`) | `EPHEMERALML_REQUIRE_MRTD=false` | Client-side measurement verification for the non-CS raw-TDX envelope path; it is not applied to a CS Launcher JWT |
| CS Launcher-JWT identity | Audience required by default; image/project/zone pins are configurable | Explicit unpinned-audience development override | Signed Confidential Space workload identity; production clients should pin audience, image digest, project, and zone |
| CS image and machine type | Production Confidential Space image (`dbgstat` `disabled-since-boot`, `STABLE` support attribute) on an Intel TDX machine (`hwmodel` `GCP_INTEL_TDX`) | `EPHEMERALML_ALLOW_CS_DEBUG_IMAGE=I_UNDERSTAND` accepts the debug image; the machine type is always checked | Whether the client talks to a workload whose operator can log in to the machine, and whether the token names the hardware that the platform label `cs-tdx` claims |
| `--synthetic` flag | Rejected in release builds | Debug builds only | Entire attestation stack uses fake quotes |
| KMS IAM binding | Decrypt only for the pinned image digest; provider accepts only the production Confidential Space image without debug, on an Intel TDX machine, in this project | `--allow-broad-binding` in `setup_kms.sh` (any image, provider condition still applies) | Which containers can decrypt model keys |

**Transport attestation vs KMS attestation**: These are separate trust anchors. The Launcher JWT is Confidential Space evidence used for KMS/WIP policy and, through `CsTransportAttestationBridge`, for the SecureChannel handshake in CS containers where configfs-tsm is not exposed. Non-CS TDX deployments can use configfs-tsm quotes. An `EPHEMERALML_EXPECTED_MRTD` value is evaluated only for that raw-TDX quote path, not for a `cs-tdx` Launcher-JWT envelope.

## GCP Architecture Differences

| Aspect | AWS Nitro | GCP TDX CVM |
|--------|-----------|-------------|
| Trust boundary | Enclave process (VSock isolated) | Entire CVM |
| Host process | Required (blind relay) | Not needed |
| Network | None (VSock only) | Full TCP/HTTPS |
| KMS auth | NSM attestation + RecipientInfo | WIP + Cloud KMS (attestation-bound) |
| Model loading | Host fetches S3, relays via VSock | CVM fetches GCS directly |
| Attestation | COSE_Sign1 (NSM) | CS Launcher JWT in Confidential Space containers; configfs-tsm quote in non-CS TDX VM paths |

## Verification

### Run all tests
```bash
bash scripts/cargo-local.sh test --features mock
```

### Run specific test suites
```bash
# Pipeline integration tests
cargo test --features mock -p ephemeral-ml-enclave --test pipeline_integration_test

# Common crate tests (receipts, types, attestation)
cargo test --features mock -p ephemeral-ml-common
```

## Further Reading

- [`docs/build-matrix.md`](docs/build-matrix.md) — Feature flag compatibility matrix
- [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md) — Trust model and HIPAA mapping
- [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) — Error codes and diagnostics
- [`docs/PRODUCTION_GCP.md`](docs/PRODUCTION_GCP.md) — Full GCP deployment guide
