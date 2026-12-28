# EphemeralML Production Deployment on GCP

The full golden path: from zero to a running confidential AI inference endpoint
on GCP Confidential Space with KMS-gated model decryption and verifiable receipts.

## Prerequisites

- GCP project with billing enabled
- `gcloud` CLI authenticated (`gcloud auth login`)
- Docker installed and running
- Rust toolchain (`rustup`, stable channel)
- `python3` with `cryptography` package (`pip3 install cryptography`)
- `jq` installed
- A clone of this repository. The `ephemeralml gcp` commands run the project's
  scripts, and some of those build the container image and the tools from the
  sources. The programs of a release archive alone are not enough for them:
  outside a clone they stop and say so.

## Architecture

```
Client
  │
  │  TCP :9000 (SecureChannel)
  ▼
┌──────────────────────────────────────────────────────────┐
│  GCP Confidential Space (c3-standard-4, Intel TDX)       │
│  ┌────────────────────────────────────────────────────┐  │
│  │  EphemeralML Container                              │  │
│  │  1. Boot → get CS attestation token                 │  │
│  │  2. STS exchange → federated access token           │  │
│  │  3. Cloud KMS decrypt → DEK                         │  │
│  │  4. Decrypt model weights → load into candle        │  │
│  │  5. Accept SecureChannel clients → inference        │  │
│  │  6. Return result + signed receipt                  │  │
│  └────────────────────────────────────────────────────┘  │
│                    │                                      │
│                    ▼                                      │
│  GCS Bucket: config.json, tokenizer.json,                │
│              model.safetensors.enc, wrapped_dek.bin,      │
│              manifest.json                                │
└──────────────────────────────────────────────────────────┘
```

## Step 1: Doctor Preflight

```bash
ephemeralml gcp doctor
# Or: bash scripts/doctor.sh
```

Expected: all checks pass. Fix any missing tools before proceeding.

## Step 2: Initialize GCP Configuration

Interactive mode:
```bash
ephemeralml gcp init
# Or: bash scripts/init_gcp.sh
```

Non-interactive mode (CI):
```bash
ephemeralml gcp init --non-interactive \
    --project my-project \
    --zone us-central1-a \
    --region us-central1
# Or with env vars:
# EPHEMERALML_GCP_PROJECT=my-project bash scripts/init_gcp.sh --non-interactive
```

All shared flags (`--project`, `--zone`, `--region`, `--bucket`, etc.) are forwarded as
environment variables to the init script. This generates `.env.gcp` with all configuration.

## Step 3: Setup GCP Infrastructure

```bash
ephemeralml gcp setup --project my-project
# Or: source .env.gcp && bash scripts/gcp/setup.sh
```

Creates:
- Artifact Registry repository
- Service account (`ephemeralml-cvm@PROJECT.iam.gserviceaccount.com`)
- IAM roles (AR reader, logging, monitoring, confidential computing, GCS reader)
- Firewall rule (TCP 9000-9002)

## Step 4: Setup KMS

```bash
# Production (KMS decrypt only for one container image):
ephemeralml gcp setup-kms --project my-project --image-digest sha256:YOUR_DIGEST

# Development (any container image that passes the provider condition):
ephemeralml gcp setup-kms --project my-project --allow-broad-binding

# Script fallback:
# bash scripts/gcp/setup_kms.sh PROJECT REGION sha256:YOUR_DIGEST
# The script also takes --key NAME after these three arguments: it then sets up
# that key of the same key ring instead of the default "model-dek".
```

Exactly one of `--image-digest` and `--allow-broad-binding` is required; the CLI refuses
both together. The CLI validates this before invoking the script, and the script rejects
a digest that is not `sha256:<64 hex>`.

**Where the digest comes from.** `YOUR_DIGEST` is the digest of the container image that
the workload runs. `deploy` builds the image and pushes it to Artifact Registry under the
tag given with `--tag` (default: the short Git commit hash). After a push the digest is
read with:

```bash
gcloud artifacts docker images describe \
    us-docker.pkg.dev/my-project/ephemeralml/enclave:TAG \
    --format='value(image_summary.digest)'
```

On a first setup the image does not exist yet. Build and push it by deploying once with
the built-in test model, which needs no key (`ephemeralml gcp deploy --model-source local
--tag v1`), read the digest, run this step with it, and in Step 6 start the same image with
`--skip-build --tag v1`. An image that is built again may have another digest; the key is
not released to it until this step is repeated with the new digest.

Creates or updates:
- Cloud KMS key ring and crypto key
- Workload Identity Pool and OIDC provider. The provider accepts only attestation
  tokens from the **production** Confidential Space image, with hardware debug
  disabled, on an Intel TDX machine, issued in this project:

  ```
  assertion.swname == 'CONFIDENTIAL_SPACE'
  && 'STABLE' in assertion.submods.confidential_space.support_attributes
  && assertion.dbgstat == 'disabled-since-boot'
  && assertion.hwmodel == 'GCP_INTEL_TDX'
  && assertion.submods.gce.project_id == '<PROJECT>'
  ```

  Tokens from the debug image (`confidential-space-debug`) are rejected at the token
  exchange, so a workload on the debug image cannot obtain the model key. The same
  holds for a machine of another type: `deploy.sh` starts Intel TDX machines, and the
  condition does not leave that to the deployment. The condition names an image
  family and a machine type; it holds no measurement of the machine.

  The provider accepts one audience, the pool audience
  (`//iam.googleapis.com/projects/<NUMBER>/locations/global/workloadIdentityPools/ephemeralml-pool/providers/ephemeralml-tdx`).
  The workload asks for a token with that audience only to exchange it for the
  model key. The token that it shows to its clients carries another audience,
  `ephemeralml-transport:` followed by the pool audience, and the provider refuses
  it. Do not add that audience to the provider: every client receives such a token.
- Decrypt permission on the key:
  - with `--image-digest`: only for
    `principalSet://iam.googleapis.com/projects/<NUMBER>/locations/global/workloadIdentityPools/ephemeralml-pool/attribute.image_digest/<DIGEST>`;
  - with `--allow-broad-binding`: for the whole pool, i.e. any container image that
    passes the provider condition. Development only; do not use it on a key that
    protects anything but public test models.
- Data Access (`DATA_READ`) audit logs for Cloud KMS on the project. Google keeps
  them off by default; without them decrypt calls are not recorded anywhere. Set
  `EPHEMERALML_SKIP_KMS_AUDIT_LOG_SETUP=true` if audit logging is managed centrally.

The script ends with a check of the resulting state and exits non-zero if it does not
match. It reads the provider back and compares the condition, the issuer, the attribute
mapping and the whole list of allowed audiences with what it set; a provider that
accepts a second audience fails the check. It also checks the decrypt bindings and the
audit logs. Other principals that hold the role `roles/cloudkms.cryptoKeyDecrypter` on
this key are reported as warnings. The check does not see other roles that allow
decryption, nor grants made on the key ring or the project; review those in the
project's IAM policy.

**Replacing the image.** Running this step with the digest of a new image adds that
image. The image set up before keeps its permission, so that both can run during a
change-over, and nothing takes it away by itself. The closing check lists every other
image that still holds the permission as a warning, each with the `gcloud kms keys
remove-iam-policy-binding` command that removes it. Run that command for an image that
should no longer get the key.

**Upgrading an existing setup.** Re-running the script applies the condition to the
existing provider and, when a digest is given, removes the pool-wide decrypt binding
that earlier versions left on the key. Earlier versions tried to pin the image with
the IAM condition `attribute.image_digest == '<digest>'`; Cloud IAM rejects that
expression and the error was suppressed, so those setups have no image pin and grant
decrypt to the whole pool. Re-run with the image digest (`--image-digest` in the CLI, the
third argument of the script) to fix them.

**End-to-end test runs.** `ephemeralml gcp e2e` (`scripts/gcp/mvp_gpu_e2e.sh`) and
`scripts/gcp/e2e_kms_test.sh` build their own image during the run, so they use the broad
binding. They set it on a key of their own, `model-dek-e2e`, and package the test model
under `models/e2e-minilm`; the decrypt permission on `model-dek` is not changed. Up to
version 0.3.0 these scripts used `model-dek` itself and left the pool-wide binding on it.
If one of them ran in the project, re-run this step with the image digest: that removes
the pool-wide binding. A test run replaces the instance that `deploy` manages and deletes
it at the end.

**GPU workloads.** The production Confidential Space image on a GPU machine
(`confidential-space` on `a3-highgpu-1g`) meets the condition: on 2026-12-23 its token
carried `STABLE`, `dbgstat` `disabled-since-boot` and `hwmodel` `GCP_INTEL_TDX`.
Releasing the model key to a GPU machine under this condition has not been tried yet.

**Auto-chain**: After successful setup, the CLI automatically persists KMS outputs to
`.env.gcp` so downstream commands (`package-model`, `deploy`, `verify`) pick them up
without manual `export`:
- `EPHEMERALML_GCS_BUCKET` / `GCP_BUCKET`
- `EPHEMERALML_GCP_KMS_KEY` / `GCP_KMS_KEY`
- `EPHEMERALML_GCP_WIP_AUDIENCE` / `GCP_WIP_AUDIENCE`

Updates are idempotent — re-running setup-kms will not create duplicates.

## Step 5: Package Model

```bash
ephemeralml gcp package-model --model-dir test_assets/minilm \
    --model-id minilm-l6-v2 --model-version v1.0.0
# Or: bash scripts/gcp/package_model.sh test_assets/minilm models/minilm \
#     --model-id minilm-l6-v2 --version v1.0.0
```

This:
1. Computes SHA-256 of plaintext weights
2. Generates DEK, encrypts with ChaCha20-Poly1305
3. Wraps DEK with Cloud KMS
4. Generates and signs `manifest.json` (includes `model_id` and `version`)
5. Uploads 5 files to GCS

Save the printed `--expected-model-hash` value.

**Model ID alignment**: The `--model-id` and `--model-version` you pass here are written
into `manifest.json`. When the server loads this manifest (GCS/GCS-KMS mode), inference
receipts will use the manifest's `model_id` and `version` — not the generic `stage-0`
default. This ensures receipts are auditable against the signed manifest.

## Step 6: Deploy

If you ran `setup-kms` via the CLI, `EPHEMERALML_GCP_KMS_KEY` and
`EPHEMERALML_GCP_WIP_AUDIENCE` are already in `.env.gcp` (auto-chained).
You only need to supply the model hash.

`deploy` builds and pushes the image again unless `--skip-build` is given. When the key
is pinned to an image digest (Step 4), start the image that has that digest: add
`--skip-build --tag TAG` with the tag whose digest you read in Step 4.

```bash
ephemeralml gcp deploy \
    --model-source gcs-kms \
    --model-hash "$EXPECTED_MODEL_HASH"
```

Or with explicit flags (overrides `.env.gcp`):
```bash
ephemeralml gcp deploy \
    --model-source gcs-kms \
    --kms-key "$EPHEMERALML_GCP_KMS_KEY" \
    --wip-audience "$EPHEMERALML_GCP_WIP_AUDIENCE" \
    --model-hash "$EXPECTED_MODEL_HASH"
```

CI mode:
```bash
ephemeralml gcp deploy --yes \
    --model-source gcs-kms \
    --model-hash "$EXPECTED_MODEL_HASH"
```

Wait ~60s for the container to start. The Launcher pulls the image, verifies it, then starts the workload.

## Step 7: Run Inference

```bash
bash scripts/gcp/verify.sh
```

The script finds the instance's address (pass `--ip <address>` to set it),
waits for the workload, runs one inference through the attested channel with
the `ephemeral-ml-client` program, and saves the receipt to
`/tmp/ephemeralml-receipt.json` with its public key in
`/tmp/ephemeralml-receipt.json.pubkey`. It needs the workload identity pool
audience, which `setup-kms` saves to `.env.gcp`; `--allow-unpinned-audience`
skips that pin, for development only. The client expects the server's token to
carry the transport audience made from that value (`ephemeralml-transport:`
followed by the pool audience), not the pool audience itself: a token with the
pool audience is the one that opens the model key, and a server before 0.3.0
showed it to its clients. Such a server is refused, with or without the pin.
`--image-digest sha256:...` also pins the deployed container image. Use it for
anything but a smoke test: the image digest is the only pin that says which code
answers. Without it the client accepts any container that runs in Confidential
Space in the pinned project and zone, also one that whoever controls the project
has put in place of yours. The audience does not replace it: a workload chooses
the audience of the token it asks for.

Whatever the pins, the client accepts the workload's attestation token only when it
names the production Confidential Space image (`dbgstat` `disabled-since-boot` and
the `STABLE` support attribute) on an Intel TDX machine (`hwmodel` `GCP_INTEL_TDX`).
A deployment made with `deploy.sh --debug` is therefore refused; for development,
`verify.sh --allow-debug-image` (which sets
`EPHEMERALML_ALLOW_CS_DEBUG_IMAGE=I_UNDERSTAND` for the client) accepts the debug
image. When Google ends the support of an image version, the image loses `STABLE`
and clients refuse it: deploy again, which takes the current image of the family.

Expected output: `Inference succeeded: 384 floats returned`, and a signed receipt.

## Step 8: Verify Receipt

`verify.sh` verifies the receipt as its last step. To run the verifier by hand:

```bash
cargo run --release --no-default-features --features gcp --bin ephemeralml-verify -- \
    /tmp/ephemeralml-receipt.json \
    --public-key "$(tr -d '[:space:]' < /tmp/ephemeralml-receipt.json.pubkey)" \
    --max-age 0
```

The verifier checks:
- Ed25519 signature validity
- Model hash matches expected when an expected hash is supplied
- Attestation hash chains to boot evidence
- Sequence/freshness policy when verifier state or policy inputs are supplied

## Step 8b: Compliance Bundle (v0.2.8+)

After inference, the client saves sidecar evidence files alongside the receipt:
- `/tmp/ephemeralml-attestation.bin` (boot attestation bytes)
- `/tmp/ephemeralml-manifest.json` (model manifest)
- `/tmp/ephemeralml-receipt.json` (signed receipt)

Collect a complete compliance bundle:

```bash
ephemeralml-compliance collect \
    --receipt /tmp/ephemeralml-receipt.json \
    --attestation /tmp/ephemeralml-attestation.bin \
    --manifest /tmp/ephemeralml-manifest.json \
    --strict \
    --output compliance-bundle.json
```

Verify against baseline profile:

```bash
ephemeralml-compliance verify compliance-bundle.json \
    --public-key "$(cat /tmp/ephemeralml-receipt.json.pubkey | tr -d '[:space:]')" \
    --profile baseline
```

The `--strict` flag ensures all evidence types referenced by baseline rules (ATT-001, ATT-002, MODEL-002, KEY-001) are present. Use `--auto-discover <dir>` to scan a directory for evidence files automatically.

## Step 9: Negative Test

Test that hash mismatch is detected:

```bash
# Deploy with wrong hash — should fail to start
bash scripts/gcp/deploy.sh \
    --model-source gcs-kms \
    --kms-key "$EPHEMERALML_GCP_KMS_KEY" \
    --wip-audience "$EPHEMERALML_GCP_WIP_AUDIENCE" \
    --model-hash 0000000000000000000000000000000000000000000000000000000000000000
```

Check logs: `gcloud compute ssh ephemeralml-cvm --command='sudo journalctl -u tee-container-runner -n 50'`

Expected: `E1003: Input validation failed` or model hash mismatch error.

## Step 10: Teardown

```bash
ephemeralml gcp teardown
# Or for CI: ephemeralml gcp teardown --yes
# Script equivalent: bash scripts/gcp/teardown.sh [--yes]
```

Deletes the CVM instance. Preserves reusable infrastructure (AR, SA, firewall).

To delete everything:
```bash
ephemeralml gcp teardown --delete-image
# Then manually: delete KMS key, SA, AR repo, firewall rule
```

## Data Destruction Checklist

For production deployments, verify each layer of data destruction:

| Layer | Action | How to Verify |
|-------|--------|--------------|
| Session keys | Automatic (`ZeroizeOnDrop`) | Included in legacy cleanup-event receipt metadata |
| DEK | Automatic (`Zeroizing<Vec<u8>>`) | Included in legacy cleanup-event receipt metadata |
| Inference buffers | Best-effort owned-buffer cleanup where ownership permits; request bytes are not independently proven erased | Included in legacy cleanup-event receipt metadata when emitted; not AIR v1 proof |
| CVM termination | Run `teardown.sh` | `gcloud compute instances list` shows no instance |
| CS image | Use `confidential-space` (NOT `-debug`) | `--image-family=confidential-space` in deploy.sh; the KMS provider condition and the client reject tokens from the debug image |
| Cloud Logging | Production deployments should avoid plaintext/debug logging; do not rely on logs as a data-deletion boundary | Verify Cloud Logging sinks and container stdout/stderr do not contain prompts, outputs, keys, or PHI |
| GCS artifacts | Delete after deployment if model rotation is not needed | `gsutil rm -r gs://BUCKET/models/` |

**Important**: Always use the production Confidential Space image (`confidential-space`),
not the debug image (`confidential-space-debug`). The debug image enables SSH and Cloud
Logging of container output, which may expose inference data. With the provider
condition set by `setup_kms.sh`, a workload on the debug image cannot obtain the model
key; deploying on the debug image for troubleshooting therefore needs a separate test
key and model. The client refuses the token of a debug image as well, unless it is
started with `EPHEMERALML_ALLOW_CS_DEBUG_IMAGE=I_UNDERSTAND`; that matters for
deployments whose model does not come through the key (`--model-source local` or
`gcs`).

The legacy `destroy_evidence` field is useful for reporting cleanup actions, but it is
not cryptographic proof of deletion and is not part of frozen AIR v1.

## Supported Configuration

| Component | CPU Value | GPU Value |
|-----------|-----------|-----------|
| Machine type | c3-standard-4 | a3-highgpu-1g (1x H100) |
| Zone | us-central1-a | us-central1-a |
| TEE type | Intel TDX | Intel TDX + NVIDIA H100 CC-mode |
| CS image | confidential-space (production) | confidential-space (production) |
| Model | MiniLM-L6-v2 (22.7M params, safetensors) | Llama 3 8B Q4_K_M (4.6GB, GGUF) |
| CUDA | N/A | 12.2 (driver 535.247.01) |
| Encryption | ChaCha20-Poly1305 (model), Cloud KMS (DEK) | ChaCha20-Poly1305 (model), Cloud KMS (DEK) |
| Transport | SecureChannel (HPKE + ChaCha20) | SecureChannel (HPKE + ChaCha20) |

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `EPHEMERALML_GCP_PROJECT` | Yes | GCP project ID |
| `EPHEMERALML_MODEL_SOURCE` | Yes | `local`, `gcs`, or `gcs-kms` |
| `EPHEMERALML_GCS_BUCKET` | gcs/gcs-kms | GCS bucket name |
| `EPHEMERALML_GCP_MODEL_PREFIX` | gcs/gcs-kms | GCS path prefix |
| `EPHEMERALML_GCP_KMS_KEY` | gcs-kms | Cloud KMS key resource name |
| `EPHEMERALML_GCP_WIP_AUDIENCE` | Confidential Space, gcs-kms | WIP audience. Used as it is for the STS exchange (gcs-kms). The attestation token shown to clients carries `ephemeralml-transport:` followed by it. |
| `EPHEMERALML_EXPECTED_MODEL_HASH` | gcs/gcs-kms | SHA-256 of plaintext weights |
| `EPHEMERALML_MODEL_SIGNING_PUBKEY` | Yes for `gcs`/`gcs-kms` | Ed25519 public key (hex, 64 chars) for signed manifest verification. Unsigned models require `EPHEMERALML_ALLOW_UNSIGNED_MODELS=I_UNDERSTAND` and are PoC-only. |
| `EPHEMERALML_LOG_FORMAT` | Optional | Set to `json` for structured JSON logs |
| `EPHEMERALML_MODEL_FORMAT` | GPU only | `gguf` for GGUF models (default: `safetensors`) |
| `EPHEMERALML_DIRECT` | Optional | `true` for single-server mode |

## GPU Deployment Variant

Deploy EphemeralML with GPU inference on GCP Confidential Space using NVIDIA H100 in CC-mode (confidential computing). This enables large model inference (e.g., Llama 3 8B) inside a TDX-attested CVM with GPU acceleration.

The AIR receipt path verifies the EphemeralML/TDX/Confidential Space evidence.
NVIDIA NRAS/vendor appraisement for tested GCP A3 evidence is a separate chain
and should not be implied by a green AIR receipt.

### Requirements

| Component | Value |
|-----------|-------|
| Machine type | a3-highgpu-1g (1x NVIDIA H100 80GB) |
| CUDA version | **12.2** (must match CS driver 535.x) |
| Model format | GGUF (Q4_K_M, Q8_0, etc.) |
| Max model size | 16GB (GCS loader limit) |
| Base image | `nvidia/cuda:12.2.2-devel-ubuntu22.04` |

### CUDA Version Requirement (Critical)

GCP Confidential Space GPU instances use cos-gpu-installer v2.5.3, which installs NVIDIA driver **535.247.01**. This driver supports CUDA **<= 12.2** only.

Using CUDA 12.6 or newer will fail at runtime with:
```
CUDA_ERROR_UNSUPPORTED_PTX_VERSION
```

The `Dockerfile.gpu` pins `nvidia/cuda:12.2.2-devel-ubuntu22.04` to avoid this.

### Build

```bash
# Build GPU container image
docker build -f Dockerfile.gpu -t ephemeral-ml-gpu .

# Tag for Artifact Registry
docker tag ephemeral-ml-gpu \
    "$REGION-docker.pkg.dev/$PROJECT/ephemeralml/ephemeral-ml-gpu:latest"

# Push
docker push \
    "$REGION-docker.pkg.dev/$PROJECT/ephemeralml/ephemeral-ml-gpu:latest"
```

### Deploy

```bash
ephemeralml gcp deploy --gpu --model-source gcs --model-format gguf
# Or: bash scripts/gcp/deploy.sh --gpu --model-source gcs --model-format gguf
```

The `--gpu` flag selects:
- Machine type: `a3-highgpu-1g` (instead of `c3-standard-4`)
- Container image: `ephemeral-ml-gpu` (instead of `ephemeral-ml`)
- Scheduling: SPOT (preemptible) for a3-highgpu availability

### Boot Timeline

| Stage | Approximate Time |
|-------|-----------------|
| Image pull | ~60s |
| cos-gpu-installer (driver 535.x) | ~45s |
| Container start | ~15s |
| GCS model fetch (4.6GB GGUF) | ~30s |
| Model load to GPU | ~20s |
| **Total boot to ready** | **~3.5 min** |

### Expected Output

With Llama 3 8B Q4_K_M (4.6GB GGUF from GCS):

```
[INFO] GPU detected: NVIDIA H100 80GB HBM3
[INFO] CUDA 12.2, driver 535.247.01
[INFO] Loading model from GCS: gs://BUCKET/models/llama3-8b-q4km.gguf (4.6GB)
[INFO] Model loaded to GPU in 20.3s
[INFO] Listening on 0.0.0.0:9000
[INFO] TDX attestation: nvidia_gpu.cc_mode: ON
```

- 50 tokens generated in ~12s (241ms/token)
- TDX attestation confirms `nvidia_gpu.cc_mode: ON`
- Ed25519-signed receipt returned to client with model hash, attestation hash, and I/O hashes

## CLI Quick Reference

All GCP operations are available through `ephemeralml gcp <subcommand>`:

| Command | Description |
|---------|-------------|
| `ephemeralml gcp doctor` | Run preflight checks (gcloud, docker, disk, auth) |
| `ephemeralml gcp init` | Initialize GCP configuration (generates `.env.gcp`) |
| `ephemeralml gcp setup` | One-time GCP infrastructure setup |
| `ephemeralml gcp setup-kms` | Cloud KMS + Workload Identity Pool setup |
| `ephemeralml gcp package-model` | Encrypt, sign, upload model to GCS |
| `ephemeralml gcp deploy` | Build container + launch Confidential Space CVM |
| `ephemeralml gcp deploy --gpu` | GPU deployment (a3-highgpu-1g + H100 CC) |
| `ephemeralml gcp verify` | Smoke test deployed CVM |
| `ephemeralml gcp teardown` | Delete the CVM |
| `ephemeralml gcp e2e` | Full end-to-end pipeline |
| `ephemeralml gcp release-gate` | Pre-release validation gate |

Config resolution: CLI flags > env vars > `.env.gcp` file > defaults. Use `--dry-run` on any command to preview without executing. Use `--help` on any subcommand for full options.
