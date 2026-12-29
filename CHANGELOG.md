# Changelog

## [Unreleased]

### Changed
- **AWS worker template `v1.7.1`**: the worker template with the bucket policy change of 0.3.1 is published as `v1.7.1`, and the runbook and the README name it. The images and the enclave measurements stay those of `v1.7`, so `ReleaseTag` stays `v1.7`; the changes of 0.3.1 to the gateway and to the stage server are in the sources and in the release archives, not in those images. A stack made from the `v1.7` template or an earlier one deletes the bucket policy with the stack; the runbook says how to save the policy and put it back, or to update the stack first.

## [0.3.1] - 2026-12-29

### Security
- **Google: test runs get a model key of their own, and the quickstart pins the image**: the end-to-end scripts (`ephemeralml gcp e2e`, which is `scripts/gcp/mvp_gpu_e2e.sh`, and `scripts/gcp/e2e_kms_test.sh`) build their image during the run, so they open their key to every container image that passes the provider condition. They did that on `ephemeralml/model-dek`, the key a production setup pins to one image digest, and nothing took it back afterwards. They now use a key of their own, `model-dek-e2e`, and a model path of their own, `models/e2e-minilm`. The production example in `QUICKSTART.md` set the key up with `--allow-broad-binding`; it now builds the image first and passes its digest. `ephemeralml gcp setup-kms` refuses `--image-digest` together with `--allow-broad-binding` (it took the broad binding and dropped the digest without a word), and `setup_kms.sh` refuses an argument it does not know. The other conditions of the provider (this project, the production Confidential Space image, no debug, Intel TDX) applied throughout. **If either script has run in a project that also holds a production model**, run `ephemeralml gcp setup-kms --image-digest <digest>` there again: it removes the pool-wide permission, and its closing check lists who may still decrypt.
- **Google: the closing check of the key setup reads the whole provider back**: `setup_kms.sh` writes the issuer, the allowed audience, the attribute mapping and the attribute condition to the workload identity provider, and its closing check compared the condition alone. A provider with a second audience, another issuer or another mapping passed. The check now compares all four, the audiences as a whole list, and stops if the provider cannot be read. An image digest set up earlier keeps its decrypt permission when the script runs with a new one, so that two versions can run side by side; for each such image the closing check now prints the command that takes the permission away, and `docs/PRODUCTION_GCP.md` has a paragraph on replacing the image. CI runs the tests of this script now.
- **AWS: the evidence bucket keeps its policy when the stack is deleted**: the evidence bucket and its key stay when a stack is deleted, but the bucket policy went with the stack. The reader named in `EvidenceReaderPrincipalArn` then lost the list and read access that policy gives, and its three deny rules (TLS only, encrypted uploads only, the evidence key only) were gone from a bucket that still held data. The policy is now kept like the bucket and the key. Nothing manages it after the stack is gone; the runbook says so. An existing stack takes the change over on its next update.
- **Stage server: a connection to its data port no longer ends it**: since 0.3.0 the control port of a stage server has a waiting line and survives health checks, port scans and probes. Its data port had none: the stage took the first connection the kernel had, and when that was a visitor that had come and gone, the handshake failed and the stage ended, without the visitor authenticating. The data port now has the same waiting line. Connections that say nothing or have hung up do not reach the stage, and one that sends something else than a handshake and stays is turned away: the stage tries the next connection, as it does on the control port (needs `confidential-ml-pipeline` 0.6.1).

### Fixed
- **Gateway: one time limit for a whole request to the worker**: on the secure worker channel `EPHEMERALML_REQUEST_TIMEOUT_SECS` applied to each message read from the worker. Sending the request was outside it, so a worker that had stopped reading could hold a large request, and the gateway's one connection, for as long as TCP kept the connection up; every heartbeat started the limit again; and a request that was sent again after a failed connection got a full limit of its own. The limit now covers the exchange from the moment the request has its turn on the connection to its answer, a retry gets what is left, and heartbeats do not buy time. The stock worker sends no heartbeats, so a healthy deployment sees no difference.
- **CLI: the `gcp` commands say that they need a clone of the repository**: run from an unpacked release archive, every `ephemeralml gcp` command ended with "Could not find EphemeralML project root". The commands run the project's scripts, and some of those build the container image and the tools from the sources, which an archive does not carry. The error now says so, names the unpacked archive when it sees one, and gives the command that clones the repository at the version of the program; `ephemeralml gcp --help`, `QUICKSTART.md` and `docs/PRODUCTION_GCP.md` say the same. The release build now checks the archive in an empty directory.
- **Google: `scripts/gcp/e2e_kms_test.sh` hands the model signing key on in a first run**: the script takes the public key of the model signing key from the output of `package_model.sh` and passes it to the server, which refuses a signed manifest without it. When no model signing key existed yet, the packaging step made one and printed its public key in a line the script did not read. The server was then started without `EPHEMERALML_MODEL_SIGNING_PUBKEY` and stopped with "manifest.json found but EPHEMERALML_MODEL_SIGNING_PUBKEY is not set", so a first run from a fresh checkout failed at that point. The script now reads both lines, as `mvp_gpu_e2e.sh` does. `ephemeralml gcp e2e`, which runs `mvp_gpu_e2e.sh`, was not affected, and the release archives do not contain `e2e_kms_test.sh`.

### Changed
- **AWS worker release `v1.7`**: the runbook, the README and the start script name `v1.7`, and the script pins the measurements of its enclave image. The script is now called `scripts/aws/start_customer_proxy_v17.sh`. The runbook says how to move from an earlier release.
- **Libraries**: `confidential-ml-transport` 0.7.1 and `confidential-ml-pipeline` 0.6.1 replace 0.7.0 and 0.6.0. The transport now gives the memory of a large message back as soon as it is sent (0.7.0 kept it until the next send), and its request for the Azure certificates has one time limit and a size limit. In the pipeline, a time limit that passes between the reports of two stages no longer leaves the orchestrator refusing every later request.

## [0.3.0] - 2026-12-27

**Upgrade both ends together.** The encrypted connection between a client or gateway and the enclave now uses `confidential-ml-transport` 0.7.0, and the version of its handshake changed. A client or gateway from before this release and an enclave from this one cannot open a session with each other, nor the other way round. An enclave image built from this release has new measurements, so pinned values (PCR0 to PCR2, the container image digest) have to be replaced as well.

### Added
- **AIR v1 spec frozen**: All normative documents (CDDL, claim-mapping, vectors, scope, dependencies, threat-model, limitations, naming) now carry `v1.0 FROZEN` status.
- **Issue #80 resolved — `model_hash_scheme`**: New optional claim (key -65549) declares how `model_hash` was computed. Defined values: `"sha256-single"`, `"sha256-concat"`, `"sha256-manifest"`. When absent, hash is treated as opaque. Added to CDDL schema, claim-mapping, scope, limitations, dependencies, and reference implementation.
- **Interop kit**: `spec/v1/interop-kit.md` — self-contained quick-start guide for external implementors. Includes claim map, verification checklist, pseudocode verifier, and golden vector reference.
- **M2 trust matrix**: `docs/security/M2_TRUST_MATRIX_STATUS.md` — complete status artifact covering all 36 `AttestCheckCode` variants, runtime enforcement, strict vs dev behavior, and 96 M2-specific tests.
- **Strict-mode enforcement tests**: 3 new integration tests proving fail-closed behavior for audience pin and MRTD pin in GCP Confidential Space mode.
- **`model_hash_scheme` roundtrip tests**: 2 new tests verifying encode/decode for present and absent `model_hash_scheme`.
- **CLI auto-chain**: `ephemeralml gcp setup-kms` now automatically persists KMS outputs (`EPHEMERALML_GCS_BUCKET`, `EPHEMERALML_GCP_KMS_KEY`, `EPHEMERALML_GCP_WIP_AUDIENCE` + `GCP_*` aliases) to `.env.gcp` so downstream commands pick them up without manual export.
- **Receipt model_id from manifest**: In direct mode, receipts now use the manifest's `model_id` and `version` when a signed manifest is loaded, instead of defaulting to the client request's model_id.
- **Nitro receipt-key extraction helper**: Added `ephemeral_ml_client::receipt_key::extract_key_from_attestation(...)` so offline verification and verifier API flows can derive the receipt signing key from a validated attestation document instead of requiring a separate exported pubkey file.

### Security
- **Gateway: an answer could go to the wrong request (secure worker channel)**: the gateway sends a request to the worker over its one connection and takes the next message for the answer. When the caller disconnected while the worker was still computing (a timeout on the caller's side is enough), the connection stayed in use with that answer on its way. The next caller received it with status `200`, together with the receipt that belongs to it, and every later answer went to the wrong request as well until the connection was closed. This concerns gateways with `CYNTRISEC_WORKER_CHANNEL=secure`; the proxy container that belongs to the AWS worker is started that way, in all AWS releases up to `cluster-a-v1.6`. The callers are those of one gateway; answers did not go from one installation to another. The gateway now closes the connection unless its request was answered and the answer was read. With the default worker channel a wrong result did not get through, because the client library compares the receipt with the request; an error message meant for an earlier request could. **If you run an AWS release up to `v1.6`, move to `v1.7`; until then, restart the proxy container after every request that its caller gave up.**
- **Direct server: whoever could reach its port could stop it**: a peer that could connect to the port of a direct or stage server could make the process exit, without authenticating, and so could a client that was gone before its answer was sent. The Google deployment starts the container with the restart policy `Never`, so the service stayed down until it was deployed again; its firewall rule admits the address ranges given to `setup.sh`, by default only the address the script was run from. The server now keeps running after failed handshakes and lost clients. It still serves one client at a time, so keep the port restricted to your clients. Found in our own review.
- **A message removed from the encrypted connection is now noticed**: up to `confidential-ml-transport` 0.6.2 somebody on the network between client or gateway and enclave could remove whole encrypted messages without the receiver noticing. Changed, repeated and reordered messages were already refused. Version 0.7.0 accepts messages only in consecutive order. Reported by Lei Peng, National University of Singapore (NUS) ([90ICEDA](https://github.com/90ICEDA)). Everything else that changed there is in the [transport's changelog](https://github.com/cyntrisec/confidential-ml-transport/blob/v0.7.0/CHANGELOG.md).
- **Legacy `verify_receipt` program removed**: the program built its certificate trust store from the `cabundle` carried inside the attestation document it was checking, not from the pinned AWS Nitro root. A document signed through a made-up certificate chain was therefore reported as genuine, together with any receipt bound to it. It also reported a receipt older than `--max-age-secs` as a warning and still exited 0. `ephemeralml-verify` (`cyntrisec-verify`), the hosted verifier and the report generator check the certificate chain against the pinned AWS Nitro root and were not affected; `ephemeralml-verify` also fails a receipt older than `--max-age`, and the hosted verifier checks the age only when the caller sets `max_age_secs`. `client/tests/forged_attestation.rs` now holds the shared attestation check and the `ephemeralml-verify` program to this with evidence made up from scratch. If you still run `verify_receipt`, switch to `ephemeralml-verify <receipt> --attestation <document>`. Reported by Lei Peng, National University of Singapore (NUS) ([90ICEDA](https://github.com/90ICEDA)).
- **Google model-key release limited to the production Confidential Space image and the pinned container**: `scripts/gcp/setup_kms.sh` now puts an attribute condition on the workload identity provider (`swname == 'CONFIDENTIAL_SPACE'`, `STABLE` support attribute, `dbgstat == 'disabled-since-boot'`, `hwmodel == 'GCP_INTEL_TDX'`, this project), so tokens from the debug image and from a machine that is not Intel TDX are rejected, and grants decrypt only to `principalSet://…/attribute.image_digest/<digest>`. Earlier versions tried to pin the image with the IAM condition `attribute.image_digest == '<digest>'`, which Cloud IAM rejects; the error was suppressed, so those setups granted decrypt to the whole pool with no image pin. Re-running it with the image digest (`ephemeralml gcp setup-kms --image-digest <digest>`, or the digest as the script's third argument) migrates an existing project: it applies the condition to the existing provider and removes the pool-wide binding. The script also enables Cloud KMS `DATA_READ` audit logs (off by default, so decrypt calls were not recorded), no longer hides errors, and checks the resulting state before it exits. Offline tests: `scripts/test_gcp_setup_kms.py`. On 2026-12-27 Google's token service accepted, at a provider with this condition, the token of a workload on the production image, refused the token of the same container on the debug image, and refused the production token once the hardware model in the condition named another machine type. The release of a key to the end was not part of that run.
- **Google client refuses a debug image and a machine that is not Intel TDX**: the client checked the signature, issuer, expiry, audience, challenge and software name of the workload's Confidential Space token, and the pins, but not which image and which machine type the token names. The debug image has the same software name as the production image, the same container runs on it with the same digest, and its operator can log in to the machine that runs the workload. A client therefore accepted a deployment on the debug image. This concerns every Google deployment whose model does not come through the key of the entry above (`--model-source local`, the default, and `gcs`), and deployments with `gcs-kms` that were set up before this release. The client now accepts a token only when `dbgstat` is `disabled-since-boot`, the support attributes contain `STABLE` and `hwmodel` is `GCP_INTEL_TDX`; the hardware model was not checked before, although the platform is called `cs-tdx`. `deploy.sh --debug` still works for development: `verify.sh --allow-debug-image`, or `EPHEMERALML_ALLOW_CS_DEBUG_IMAGE=I_UNDERSTAND` for the client, accepts the debug image. An image version that Google no longer supports loses `STABLE` and is refused as well; deploy again to get the current one. The checks are tested with tokens that carry the claims of our own deployments' tokens and are signed by a test key (`cargo test --no-default-features --features gcp -p ephemeral-ml-client`, which CI now runs). On 2026-12-27, on Google Cloud, the client and `verify.sh` refused a deployment on the debug image and accepted it with the allowance; a machine that is not Intel TDX and an image without `STABLE` have been tried in tests only. Found in our own review.
- **Google: the token shown to clients was good for the model key**: in Confidential Space the server proves itself to every client with a token from the Launcher. The token is part of the server's first message and travels before the connection is encrypted. The server asked for it with the workload identity pool audience, which is also the audience of the token that it exchanges at Google's Security Token Service for access to the model key, so one could be used for the other. Whoever could connect to the server's port, or read the traffic, received a token that the identity provider accepts, and with it, for up to an hour, the workload's right to decrypt with the model key. Reading the model also takes the wrapped data key from the model bucket. This therefore concerns deployments with `--model-source gcs-kms`, and a party that can read that bucket and reach the port; the firewall rule of `setup.sh` admits the address ranges given to it, by default only the address it was run from. Until this release the setup script left the audit logs for decrypt calls off (see the entry on the key above). Unless they were on for another reason, the logs of an existing deployment do not show whether such a token was used. The server now asks for the token it shows to clients with an audience of its own, `ephemeralml-transport:` followed by the pool audience. The provider that `setup_kms.sh` creates accepts the pool audience only. The client accepts no token with another audience in the handshake, with or without an audience pin, so a client of this release refuses a server from before it. The configuration does not change: `EPHEMERALML_GCP_WIP_AUDIENCE` and `EPHEMERALML_EXPECTED_AUDIENCE` stay the pool audience. On 2026-12-27, on Confidential Space machines, Google's token service exchanged the token from the first message of a server before this change, and refused the one of a server with it, at the same provider. A token from an older server stays valid for up to an hour after that server is stopped. Found in our own review.
- **Chained verifier requires a freshness mechanism**: `verify_air_v1_receipt_chained` now reports TEE provenance only when the policy binds a verifier nonce (`expected_nonce`) or `cti` deduplication (`seen_cti`), as the AIR draft's Validator Behavior requires. Without one the result stays AIR-local and lists `FRESH_BINDING` among the skipped identity checks.
- **Verifier image base updated**: `Dockerfile.verifier` pins `gcr.io/distroless/cc-debian13:nonroot` at the digest current on 2026-12-22. The build's vulnerability scan refuses an image with any HIGH or CRITICAL finding, and the previous pin (from 2026-11-19) now has five. The new one has a single finding left, `CVE-2026-146838` in `libc6`, which has no fix for Debian 13 yet and does not apply to the verifier; `.trivyignore` accepts it until 2027-03-31 and gives the reason.
- **Hosted verifier requires a verifier nonce for `tee_provenance`**: `POST /api/v1/verify/upload` now reports `tee_provenance` only when, in addition to the attestation checks and a matching runtime PCR policy, the caller supplies `expected_nonce_hex` and the receipt carries that nonce. Without it the response is `platform_attested`, with a new `freshness_binding` check and a warning that says what is missing. The upload form has a field for the nonce. This is the AIR draft's Validator Behavior rule (a freshness mechanism before TEE provenance) applied to the service; the service keeps no record of receipts it has seen, so the nonce is the only mechanism it can bind.
- **Report generator takes its level from the chained verifier**: `ephemeralml-report` used to label a report `tee_provenance` when the receipt named the attestation sidecar and was signed by the key that sidecar carries. With `--attestation` it now runs `verify_air_v1_receipt_chained`, so the receipt's measurements are reconciled against the sidecar, appraised against reference values (new `--expected-pcr0`, `--expected-pcr1`, `--expected-pcr2`) and a freshness mechanism is required: the verifier nonce the receipt carries (new `--expected-nonce`), or `cti` deduplication against a ledger of accepted receipts (new `--seen-cti-file`) for receipts that carry no nonce. Without those inputs the report says `air_local` and a warning names what was not supplied; a sidecar that cannot be authenticated now fails the `platform_attestation` check instead of passing it. `policy.require_tee_provenance` is true only when all of the inputs are given. The 2026-05-03 AWS evidence packet and the page that shows it carry a note on what its `tee_provenance` label covers.
- **Dependency advisories cleared**: `cargo audit` reports no vulnerabilities again (26 before, in `rustls`, `rustls-webpki`, `webpki-roots`, `webpki-root-certs`, `quinn-proto`, `quinn-udp`, `openssl`, `ctutils`, `crypto-bigint` and `zip`). The lockfile was updated, `hpke` is now built without its unused P-256 backend, and Candle moved from 0.9 to 0.11. The GPU image (`Dockerfile.gpu`, `--features gcp,cuda`) builds with Candle 0.11 and ran on an H100 in Confidential Space on 2026-12-23: MiniLM gave the original model's vectors. Other models have not been run on a GPU since the update.
- **Closed RUSTSEC-2026-0098 / -0099 / -0104 (`rustls-webpki 0.101.7`)**: Disabled AWS SDK service-crate default features in `host`, `enclave` (production-feature deps), `ephemeralml-doctor`, and `ephemeralml-smoke-test`, and explicitly re-enabled only `behavior-version-latest`, `rt-tokio`, `default-https-client` (+ `credentials-process` + `sso` for `aws-config`; + `http-1x` + `sigv4a` for `aws-sdk-s3`). The deprecated service-crate `rustls` feature, which mapped to `aws-smithy-runtime/tls-rustls` → `aws-smithy-http-client/legacy-rustls-ring` → Rustls 0.21 → `rustls-webpki 0.101.7`, is no longer enabled. Verified via `cargo audit`, `cargo tree -i rustls-webpki@0.101.7 --workspace` (empty), `cargo tree -i rustls@0.21.12 --workspace` (empty), and the full workspace test suite (752 passed / 0 failed).
- **Fail-closed `.env.gcp` persistence**: `setup-kms` now fails if `.env.gcp` update fails, instead of warning and continuing. Operators see the failure before proceeding to downstream commands.
- **Fail-closed manifest parse**: If manifest JSON is present but fails to parse, the server rejects the request instead of silently falling back to the client's model_id. Preserves receipt integrity semantics.
- **Structured trust verification (M2)**: 4-layer trust model (T1_PARSE → T2_CRYPTO → T3_CHAIN → T4_POLICY) with 36 typed error codes, TDX DCAP chain hardening (T3_CHAIN), and CS JWT verification hardening (CsJwtVerifyError enum with runtime enforcement).
- **AIR v1 audit fixes**: Pipeline chaining now excludes AIR v1 sidecar tensors from legacy `previous_receipt_hash`, `ephemeralml-verify` rejects legacy-only flags in AIR mode instead of silently ignoring them, and GCP `verify.sh`/`mvp_gpu_e2e.sh` support strict AIR v1 verification enforcement (enabled by default in MVP E2E via `EPHEMERALML_REQUIRE_AIR_V1_VERIFY=true`).
- **Nitro AIR/trust-center evidence path**: The Nitro pipeline now emits a boot attestation sidecar (`__attestation__`), `ephemeralml-verify` can verify both legacy and AIR v1 receipts from that attestation, and the verifier API upload flow accepts `attestation_file` as an alternative to raw public-key input.

### Fixed
- **Receipt bundle address no longer lost on Nitro**: after the parent's egress helper answers and closes, the enclave kernel (4.14) sometimes reports the close as `ENOTCONN` instead of end of stream. `enclave/src/egress_vsock_client.rs` took that for a failed upload although the answer had arrived in full, and the inference response was returned without `x-cyntrisec-bundle-url` / `x-cyntrisec-bundle-sha256`. `ENOTCONN` after received data now ends the read; the CBOR decoder still rejects an incomplete answer, and `ENOTCONN` before any data stays an error.
- **MiniLM vectors now equal the original model's**: the BERT engine called the model without an attention mask while the model's tokenizer pads every text to 128 tokens, so the model read the padding as text. Vectors had a cosine of 0.56 to 0.74 to the original model's on short texts (texts that fill 128 tokens were not affected). The mask is now passed (`enclave/src/candle_engine.rs`, and `common/src/inference.rs` used by the bare-metal baseline), and `enclave/tests/candle_inference_test.rs` compares the output with references computed by PyTorch from the original weights (largest difference about 1e-6). **Vectors made before this change must not be mixed with new ones: re-embed stored texts.** Unchanged: vectors are mean-pooled and not scaled to length 1, and a text is cut at the tokenizer's limit of 128 tokens (the `sentence-transformers` runtime reads 256).
- **Several inputs in one embeddings request**: each input is a separate inference with its own receipt and bundle, but the response named only the last. With JSON metadata enabled every item of `data` now carries its own `_ephemeralml` object, and `x-ephemeralml-receipt-count` / `x-cyntrisec-receipt-count` gives the number of receipts when there are several. A single-input response is unchanged. An empty string as input is refused with `400` instead of reaching the worker and coming back as `502`.
- **Google scripts in the release archives**: they load `lib.sh` and `ui.sh`, and the archives did not contain these two files. In the 0.2.9 archives `deploy.sh` and `verify.sh` stopped at their first lines for this reason. Both files are packed now, and the packaging step stops when a file that a script loads is missing.
- **Evidence reader can decrypt retained bundles (AWS worker template)**: the evidence key policy allowed `EvidenceReaderPrincipalArn` to decrypt only when the S3 encryption context was an object ARN (`<bucket>/*`). The evidence bucket has S3 Bucket Keys enabled, and S3 then presents the bucket ARN, so every read by the reader was refused with `kms:Decrypt` `AccessDenied`. The policy now accepts both forms, for this bucket only. `scripts/aws/test_worker_template.sh` guards it in CI.
- **Pilot runbook**: the published `v1.6` template has no `EvidenceReaderPrincipalArn` parameter, and the runbook's commands failed with it; the runbook now says so and passes it only for later templates. Added the "Clean Up" section that `scripts/aws/start_customer_proxy_v16.sh` points to: what a deleted stack leaves behind on purpose, and how to keep or remove it. The runbook also says that the three CloudWatch log groups of the stack stay empty in this release (the services log to the instance's journal).
- **Gateway: the secure worker channel reconnects without a request**: a lost connection to the worker was opened again only by the next request, although `/health` said `reconnecting` and `gateway-api/docs/HEALTH.md` describes a background task. `/readyz` answers 503 while there is no connection, so a gateway behind a load balancer that follows `/readyz` got no further request and stayed out of service, and one that was started without the preflight never became ready. The gateway now opens the connection in the background, when it starts and whenever the connection is lost.
- **Direct mode recovers by itself**: the direct server talks to one client at a time and cannot stop a request that it has started, and the gateway and the client library did not allow for that. After a caller had disconnected, a request had timed out or the server had been restarted, the gateway could stay without a usable connection until it was restarted. Four changes belong together:
  - **Client library**: a connection is used again only when its last request was answered. If a request fails, times out or is dropped part-way, `SecureEnclaveClient` closes the connection, and the new `has_channel()` says whether there is one. `establish_channel` closes the old connection before it opens a new one, and starts with a new receipt counter, because the server numbers the receipts of every session from zero. A heartbeat is no longer taken for the answer.
  - **Gateway**: when a caller disconnects, its request is finished in the background, so the connection stays in order for the callers who are waiting.
  - **Client library and gateway**: a worker that has been unreachable for half a minute counts as gone, and the connection to it is closed. A worker whose machine is restarted does not hang up, so a request that was waiting for its answer kept everybody else waiting until it timed out, after two minutes by default, even if the worker had long been back.
  - **Direct and stage servers**: connections are accepted at any time and wait in line. One that has not sent anything yet, such as a TCP health check, does not hold up the others, and one that is gone is skipped. The server keeps running after failed handshakes and lost clients (see Security). A client that vanished without closing its connection is let go after a minute.

### Changed
- **`confidential-ml-transport` 0.6.2 to 0.7.0, `confidential-ml-pipeline` 0.5.2 to 0.6.0**: handshake protocol version 5. The enclave's evidence now carries the nonce that the client or gateway sends in its first message, and the client or gateway compares the two. `docs/THREAT-MODEL-STRIDE.md` (T-16) says what this covers and what limited the age of the evidence before.
- **Threat model revised** (`docs/THREAT-MODEL-STRIDE.md`, version 0.3): it now says that the handshake shows which code answered, not which machine, and withdraws the claim that diversion attacks do not apply.
- **Version numbers**: the crates that were at 0.2.9 are now at 0.3.0. `ephemeralml-gateway` goes from 0.1.0 to 0.2.0; `/health` shows that number.
- **Release workflow**: the x86-64 macOS build runs on `macos-15`, because GitHub has retired `macos-14`. The workflow can also be started by hand; it then builds everything and publishes nothing.
- **Release archives**: `ephemeralml-orchestrator` is no longer in the Linux x86-64 archive. Since May it builds only with the `mock` feature (simulated attestation) and is meant for the local two-stage demo, `scripts/run_pipeline_demo.sh`, which builds it from a checkout.
- **Verification page model version**: the result panel no longer shows a doubled "v" ("vv1.0") when the receipt's model version already starts with one, as the legacy sample's does.
- **`ephemeralml-report` exit status**: the program exits 3 when the report it wrote does not pass. It used to exit 0 whenever a report was written, whatever the report said, so a caller that read only the exit status took a rejected receipt for an accepted one. The other statuses keep their meaning: 1, no report was written (unreadable input, values that do not parse); 2, the command line was not understood. `--help` lists them.
- **GPU deploy image family**: `scripts/gcp/deploy.sh --gpu` now boots the standard Confidential Space image families (`confidential-space`, `confidential-space-debug`) instead of the GPU preview families, which were last updated in July 2025. On 2026-11-18 a machine booted from `confidential-space-preview-cgpu` was refused a launcher token by Google's attestation service and shut down before the workload started; the standard family ran the same workload on an H100. `--gpu --debug` has not been run on the standard family.
- **`ephemeral-ml-common` API cleanup**: Removed unused public surface that had no in-repo callers: `VERSION`, `SessionInfo`, `SessionStatus`, `cbor::map_contains_key()`, `metrics::peak_rss_mb()`, `ModelInfo::{weights_key, config_key, tokenizer_key}`, `InputValidator::{validate_manifest_size, validate_payload_size, validate_session_count, validate_session_duration, limits}`, and `ValidationError::{ManifestTooLarge, PayloadTooLarge, TooManySessions, SessionTooLong, SizeLimitExceeded}`. This is an intentional breaking API reduction; callers should use `map_get(...).is_some()`, `peak_rss_mb_with_source().0`, direct artifact key formatting where needed, and custom limit checks around `ValidationLimits` where those removed helpers were previously used.
- **GCP operator script hardening**: `setup_kms.sh`, `deploy.sh`, `verify.sh`, `teardown.sh`, `package_model.sh`, and `mvp_gpu_e2e.sh` now auto-load `.env.gcp`, fail earlier on non-interactive `gcloud` account issues, reuse matching packaged model artifacts in GCS, and bound upload hangs with explicit timeouts.
- **GPU teardown summary fix**: `teardown.sh` no longer prints a false CPU cost estimate on GPU runs. CPU keeps the built-in estimate; GPU only prints an estimate when an explicit hourly rate is supplied.
- **Nitro orchestration measurement handling**: The single-stage Nitro host now enforces PCR pinning through the host `SessionConfig` instead of echoing the same measurements into `StageSpec`. This keeps host-side attestation fail-closed while avoiding an invalid enclave attempt to verify the non-TEE host as another enclave during the data-channel handshake.

## [0.2.9] - 2026-02-19

### Added
- **`--count` load test flag**: `ephemeralml infer --count N` sends N inference requests over a single encrypted channel, with per-request timing and p50/p95/p99/RPS summary output.

### Validated
- **CPU 300-request sustained load**: 100+200 sequential requests over GCP TDX Confidential Space (c3-standard-4), zero failures, ~4 RPS, p50=230ms.
- **GPU 100-request load test**: a3-highgpu-1g (H100 CC, Spot), zero failures, 3.43 RPS, p50=270ms.
- **Encrypted model reuse**: 5 fresh CVM deployments, each independently obtaining attestation + KMS key + model decrypt, all successful, GCS objects immutable.
- **Compliance overhead**: Receipt verify 3-4ms, compliance collect+verify 4-5ms (<2% of inference).
- **Mock-mode hardening**: `verify_receipt` exit codes (0=VERIFIED, 1=INVALID, 2=ERROR), error hint gating behind `cfg!(feature = "mock")`, CI mock-gate job.

### Changed
- **Version bump**: All crates from 0.2.8 to 0.2.9.

## [0.2.8] - 2026-02-19

### Added
- **Compliance evidence completeness**: Server now returns boot attestation bytes (base64) and model manifest JSON as sidecar fields in the inference response. Client saves them as `/tmp/ephemeralml-attestation.bin` and `/tmp/ephemeralml-manifest.json`.
- **`collect --manifest`**: New flag to include model manifest JSON in compliance bundles.
- **`collect --strict`**: Fail if attestation or manifest evidence is missing (required by ATT-001, ATT-002, MODEL-002, KEY-001).
- **`collect --auto-discover`**: Scan a directory for `*.bin` attestation and `manifest.json` files, auto-adding them to the bundle.
- **Enriched cleanup-event reporting**: Legacy EphemeralML receipts now include 5 destroy actions (3 `explicit_zeroize` + 2 `drop_on_scope_exit`) covering output bytes, output tensor, generated text, session DEK, and ephemeral keypair.
- **6 new conformance tests**: CT-020 (strict receipt-only fails), CT-021 (complete bundle types), CT-022 (auto-discover), CT-023 (all 16 baseline rules pass), CT-024 (ATT-002 hash mismatch), CT-025 (enriched cleanup-event reporting).
- **E2E script**: Updated to copy sidecar evidence files and use `--strict`/`--manifest`/`--attestation` flags in compliance collect.

### Changed
- **Version bump**: All crates from 0.2.7 to 0.2.8
- **`base64` dependency**: Now non-optional in enclave crate (was gcp-only) to support sidecar encoding in all modes.
- **`DirectInferenceResponse`**: New optional fields `boot_attestation_b64` and `model_manifest_json`.
- **`InferenceResult`/`InferenceHandlerOutput`**: Extended with the same optional fields on the client side.

### Security
- Boot attestation bytes are captured at boot time and passed immutably via `Arc<Vec<u8>>` — no copies or mutations after initial capture.
- Sidecar fields are `Option<T>` — mock mode returns `None`, no synthetic evidence is generated.
- `--strict` mode enforces fail-closed collection: bundles missing any evidence type referenced by baseline rules exit non-zero.

## [0.2.7] - 2026-02-19

### Added
- **Cleanup-event reporting in legacy receipts**: `DestroyEvidence` and `DestroyAction` types were added to the legacy EphemeralML receipt schema. Receipts from v0.2.7+ enclaves can include self-reported cleanup actions (session key zeroization, DEK wipe, buffer clearing). This is not cryptographic proof of deletion and is not part of frozen AIR v1.
- **Verifier strict mode**: `--require-destroy-event` flag on `ephemeralml verify`. When set, verification fails if cleanup-event reporting is absent or empty. Fail-closed by default.
- **DESTROY-001 compliance rule**: New rule in baseline and HIPAA profiles. Checks that legacy receipts contain cleanup-event reporting with at least one action.
- **EML-DESTROY-001 baseline control**: Cleanup-event reporting mapped to baseline control registry.
- **HIPAA audit mapping**: DESTROY-001 added to HIPAA-AUDIT-001 control (164.312(b) audit controls).
- **Zeroization throughout**: Enclave request/response buffers, DEK/model decrypt buffers, transport payload buffers, and pipeline stage intermediates all wrapped in zeroizing types.
- **Security model documentation**: `docs/SECURITY_MODEL.md` and `docs/PRODUCTION_GCP.md` updated with data destruction guarantees, best-effort vs guaranteed behavior, and trust model boundaries.
- **6 new conformance tests**: CT-017 (missing cleanup-event reporting fails), CT-018 (empty actions fail), CT-019 (verifier require-destroy-event flag positive/negative/strict).

### Changed
- **Version bump**: All crates from 0.2.5 to 0.2.7
- **Baseline profile**: 16 rules (was 15), 16 controls (was 15)
- **HIPAA audit control**: Now includes DESTROY-001 alongside SIG-001, SEQ-001, CHAIN-001

### Security
- Legacy cleanup-event reporting is backward-compatible: old receipts without `destroy_evidence` deserialize successfully (`Option<DestroyEvidence>`, `#[serde(default)]`).
- Fail-closed: `--require-destroy-event` defaults to off; when enabled, missing evidence is a hard verification failure.

## [0.2.5] - 2026-02-18

### Added
- **API key authentication**: Verify endpoints require `Authorization: Bearer <key>` or `X-API-Key: <key>`. Fail-closed: startup fails without `--api-key` or `--insecure-no-auth`.
- **Per-IP rate limiting**: 60 req/min/IP default via `--rate-limit`. Returns 429 when exceeded. Health endpoint exempt.
- **CORS tightening**: With auth enabled, startup fails if no `--cors-origin` unless `--allow-permissive-cors` is set.
- **New policy fields in verifier API**: `expected_attestation_source` and `expected_image_digest` on both JSON and multipart endpoints.
- **Verifier API documentation**: `docs/verifier-api.md` with auth, rate limits, policy fields, curl examples.
- **12 new tests**: Auth success/failure (Bearer + X-API-Key), rate limit enforcement, policy field acceptance/skip, backward compatibility, health/landing auth exemption.

### Changed
- **Version bump**: All crates from 0.2.4 to 0.2.5

### Security
- No silent insecure defaults. Auth, rate limiting, and CORS require explicit opt-out with loud warnings.
- New env vars: `EPHEMERALML_VERIFIER_API_KEY`, `EPHEMERALML_VERIFIER_NO_AUTH`, `EPHEMERALML_VERIFIER_RATE_LIMIT`.
- New CLI flags: `--api-key`, `--insecure-no-auth`, `--rate-limit`, `--allow-permissive-cors`.

## [0.2.4] - 2026-02-18

### Fixed
- **Clippy `--tests` warnings**: Fixed `clone_on_copy`, `useless_conversion`, `redundant_field_names`, `needless_borrows_for_generic_args` in enclave test code (`model_loader.rs`, `pipeline_integration_test.rs`)
- **Dead code lint in test helpers**: Added `#[allow(dead_code)]` to `MockHttpServer` (used across modules but clippy `--tests` flags it)
- **Stale doc references**: Removed remaining `--allow-synthetic-transport` / `ALLOW_SYNTHETIC_TRANSPORT` mentions from historical GCP hardware notes. The account-specific report is no longer part of the public documentation set.

### Changed
- **Version bump**: All crates from 0.2.2 to 0.2.4

## [0.2.2] - 2026-02-18

### Fixed
- **GCP deploy scopes**: Changed from narrow scopes to `cloud-platform` (fixes 403 on Confidential Space)
- **Fail-closed attestation on CS**: CS mode now uses Launcher JWT via `CsTransportAttestationBridge` (configfs-tsm is not exposed inside CS containers)
- **Empty env var crash**: Dockerfile `ENV=""` + clap `Option<String>` yielded `Some("")` not `None`, crashing on model hash and signing key checks
- **Receipt request_hash mismatch**: Enclave now hashes full serialized request (matching client), not just `input_data` field
- **CLI verify missing flags**: Added `--format`, `--expected-model`, `--measurement-type` to `ephemeralml verify`

### Added
- **Multi-platform release binaries**: Linux (amd64/arm64, glibc/musl) + macOS (arm64/amd64) — 6 targets via CI matrix
- **Installer auto-detection**: `install.sh` detects OS, architecture, and libc variant (musl vs glibc)
- **Installer script** (`scripts/install.sh`): `curl -fsSL .../install.sh | bash` installs CLI binaries to `~/.ephemeralml/bin/`
- **JSON output for verify**: `ephemeralml verify --format json` returns machine-readable verification results

## [0.2.0] - 2026-02-18

### Added
- **Prebuilt CLI binaries via GitHub Releases**: `ephemeralml`, `ephemeralml-verify`, `ephemeralml-compliance`, `ephemeralml-orchestrator` shipped as `ephemeralml-{tag}-linux-amd64.tar.gz` with SHA256SUMS
- **GitHub Actions release workflow** (`.github/workflows/release.yml`): Triggered on `v*` tag push — builds Linux binaries, pushes Docker image to GHCR, creates GitHub Release
- **MVP GPU E2E script** (`scripts/gcp/mvp_gpu_e2e.sh`): One-command 10-step golden path with GPU support, compliance bundle verification, and negative tests
- **`--allow-synthetic-transport` flag**: Added in 0.2.0, removed in 0.2.3 (dead code — CS mode uses Launcher JWT via `CsTransportAttestationBridge`, `--synthetic` controls TeeAttestationProvider)

### Changed
- **Version bump**: All crates from 0.1.0 to 0.2.0
- **QUICKSTART.md**: Restructured to lead with 30-second verify, 5-minute local demo, and full GCP GPU deployment
- **Dockerfiles**: Added launch policy label

### Security
- **Fail-closed attestation**: CS deployments without configfs-tsm now fail with a clear error instead of silently falling back to synthetic transport quotes. This closes a trust gap where a misconfigured Confidential Space deployment could silently serve unattested transport channels.

## [3.1.0] - 2026-02-17

### Added
- **GPU Confidential Space deployment**: a3-highgpu-1g with NVIDIA H100 in CC-mode, TDX attestation confirms `nvidia_gpu.cc_mode: ON`
- **CUDA 12.2 support**: Matches GCP Confidential Space cos-gpu-installer v2.5.3 (driver 535.247.01). CUDA 12.6+ fails with `CUDA_ERROR_UNSUPPORTED_PTX_VERSION`
- **Llama 3 8B GGUF inference**: Q4_K_M quantized (4.6GB), 50 tokens in 12s (241ms/token) on H100 with TDX attestation and Ed25519-signed receipts
- **GCS loader improvements**: 16GB max model size (was 4GB), 600s timeout (was 120s), Content-Length pre-check for early rejection of oversized models
- **`Dockerfile.gpu`**: GPU container build based on `nvidia/cuda:12.2.2-devel-ubuntu22.04`
- **`.dockerignore`**: Reduces build context size
- **Launch policy labels**: Container metadata for Confidential Space policy enforcement
- **`--gpu` flag for deploy.sh**: Selects a3-highgpu-1g machine type and GPU container image

### Changed
- **GCS loader**: Increased default size limit from 4GB to 16GB and timeout from 120s to 600s
- **Documentation**: Updated README, QUICKSTART, build-matrix, and PRODUCTION_GCP to reflect GPU capability

## [3.0.0] - 2026-02-13

### Added
- **GCP Confidential Space integration**: Full `--features gcp` path for deploying on Intel TDX CVMs (c3-standard-4)
- **TDX attestation provider**: `TeeAttestationProvider` in `enclave/src/tee_provider.rs` — builds TDX quotes via configfs-tsm, wraps them in `TeeAttestationEnvelope` (CBOR) with receipt signing key in user_data
- **TDX attestation bridge**: `TeeAttestationBridge` adapts the TDX attestation envelope to `confidential-ml-transport` trait interface, propagating receipt key through the full CBOR envelope
- **Client TDX verifier**: `TdxEnvelopeVerifierBridge` in `client/src/attestation_bridge.rs` — decodes CBOR envelope, verifies inner TDX document via `TdxVerifier`, extracts user_data for receipt key delivery
- **MRTD measurement pinning**: `EPHEMERALML_EXPECTED_MRTD` environment variable for TDX measurement enforcement on the client side
- **GCP KMS client**: `GcpKmsClient` in `enclave/src/gcp_kms_client.rs` — Attestation API challenge/verify + STS token exchange + Cloud KMS Decrypt API, wired into runtime model loading for `--model-source=gcs-kms`
- **GCS model loader**: `GcsModelLoader` in `enclave/src/gcs_loader.rs` — fetches encrypted models from Google Cloud Storage
- **Three-way feature exclusivity**: `mock`, `production`, `gcp` are mutually exclusive via `compile_error!` guards in all three crates (client, enclave, host)
- **Feature-driven dependency activation**: Transport/pipeline features (`mock`, `tcp`, `tdx`, `vsock`) are now driven by crate feature flags instead of hardcoded in base dependency declarations

### Changed
- **Client verifier dispatch**: 3-way dispatch — `MockVerifierBridge` (mock), `TdxEnvelopeVerifierBridge` (gcp), `CoseVerifierBridge` (production)
- **Test module gating**: All test modules that import mock types are now `#[cfg(all(test, feature = "mock"))]` instead of bare `#[cfg(test)]`, fixing compilation under `--features gcp`
- **Workspace description**: Updated to include GCP Confidential Space
- **Documentation**: Updated README, QUICKSTART, build-matrix, design doc, CONTRIBUTING, SECURITY, and requirements to reflect multi-cloud support

## [2.0.0] - 2026-02-12

### Added
- **Pipeline integration**: End-to-end inference via `confidential-ml-pipeline` orchestrator with per-stage attestation, health checks, and graceful shutdown
- **Working demo**: `bash scripts/demo.sh` runs MiniLM-L6-v2 inference end-to-end — loads model, sends text, returns 384-dim embeddings + signed Attested Execution Receipt
- **Stage executor**: `EphemeralStageExecutor` bridges Candle inference engine with pipeline framework, generates receipts alongside inference outputs
- **Attestation bridge**: Adapts EphemeralML attestation providers to `confidential-ml-transport` trait interface
- **CLI args for enclave**: `--model-dir` and `--model-id` flags via clap for model loading configuration
- **Receipt pretty-printer**: Host displays full receipt with hex-encoded hashes, PCR measurements, Ed25519 signature status
- **Embedding display**: Host shows dimensions, first 5 values, L2 norm of output embeddings
- **Pipeline integration tests**: 10 tests covering init, health check, forward, receipt generation, multi-batch, and shutdown
- **Scripts**: `scripts/demo.sh` (one-command demo), `scripts/download_model.sh` (model weight management)

### Changed
- **Architecture**: Migrated from custom HPKE/VSock protocol to `confidential-ml-transport` SecureChannel + `confidential-ml-pipeline` orchestrator
- **Removed legacy code**: Deleted custom HPKE sessions, VSock framing, session manager, assembly layer, spy mode, and standalone benchmark binaries (functionality now provided by transport/pipeline crates)
- **Test count**: 99 tests passing across 6 crates (down from 111 — removed tests for deleted legacy code, added pipeline integration tests)

### Fixed
- **Model loading**: Enclave now loads model weights before starting pipeline (was creating empty engine causing "Model not loaded" errors)

## [1.0.3] - 2026-02-01

### Added
- **Comprehensive Benchmark Suite**: 6 benchmark binaries covering all performance-critical paths
  - `benchmark_baseline`: Raw inference throughput (MiniLM, 22.7M params)
  - `benchmark_enclave`: Full enclave pipeline with VSock + crypto overhead
  - `benchmark_crypto`: HPKE session + AES-GCM encrypt/decrypt microbenchmarks
  - `benchmark_e2e`: End-to-end latency from client request to decrypted response
  - `benchmark_concurrent`: Multi-client throughput scaling (1–64 concurrent sessions)
  - `benchmark_cose`: COSE_Sign1 attestation verification with P-384 cert chain
- **Benchmark Results**: Published benchmark bundles from m6i.xlarge (Nitro-enabled) under `artifacts/benchmarks/`
- **Benchmark Documentation**: Specification, methodology, and analysis in `docs/`

### Changed
- **Repository polish**: Added CONTRIBUTING.md, CODE_OF_CONDUCT.md, SECURITY.md
- **CI pipeline**: GitHub Actions workflow for fmt, clippy, and test checks
- **Issue/PR templates**: Standardized bug report, feature request, and PR templates
- Cleaned up old/superseded benchmark result files

## [1.0.2] - 2026-01-29

### Fixed
- **Critical VSock Protocol Regression**: Fixed mismatch between enclave and host message framing
  - Unified `VSockMessage.sequence` type to `u32` (was inconsistent `u64` vs `u32`)
  - Standardized `MessageType` enum values across all crates
  - Header size now consistently 9 bytes: `[len:4][type:1][seq:4]`
- **S3WeightStorage**: Added missing `Clone` derive for production builds

### Added
- **ModelLoader**: Comprehensive model loading with integrity verification
  - Ed25519 manifest signature verification
  - SHA-256 hash validation against manifest
  - Safetensors format validation with dtype enforcement (F32/F16/BF16)
- **Audit Logging**: `AuditLogger` with automatic sensitive data sanitization
- **STATUS_SUMMARY.md**: Added detailed progress tracking document

### Verified
- E2E path: `Enclave → VSock → Host Proxy → S3 → Host Proxy → VSock → Enclave`
- Encrypted artifact hash verification working
- Production mode boot health check passing

## [1.0.1] - 2026-01-28

### Added
- Benchmark binary with MiniLM inference
- Attested Execution Receipt (AER) generation
- Real NSM attestation integration

## [1.0.0] - 2026-01-27

### Added
- Initial release with core functionality
- HPKE encrypted sessions
- KMS RecipientInfo with RSA-2048
- Candle inference engine
