# Cyntrisec Pilot Deployment Runbook

This is the canonical customer-facing AWS BYOC runbook for the Cluster A
`v1.7` release and its worker template `v1.7.1`.

This runbook validates the AWS worker stack after the Cluster A release
artifacts have been published and the signed worker template has been uploaded
to the release S3 bucket. CloudFormation launches from the S3 regional URL, not
from the branded `templates.cyntrisec.com` mirror.

## Prerequisites

- AWS CLI authenticated into the pilot account.
- A released tag such as `v1.7`.
- `enclave-measurements.json` from the Cluster A image release workflow.
- `worker-template.json` from the same release workflow, containing the S3
  template URL and optional S3 `versionId`.
- `cosign` installed locally for template verification.
- Docker installed locally for the customer-side proxy.
- `cyntrisec-verify` available locally.

## Verify Template Before Deploy

Download the versioned worker template and verify it before opening the
CloudFormation launch URL. This validates the template itself, not only the OCI
artifacts that the template later pulls during instance boot.

The template is `v1.7.1`, an update of the template alone. The images and the
enclave measurements are those of `v1.7`, so `ReleaseTag` stays `v1.7`.

```bash
TEMPLATE_BASE=https://s3.us-east-1.amazonaws.com/cyntrisec-public-templates-us-east-1/aws/v1.7.1
curl -fsSLO "$TEMPLATE_BASE/worker.yaml"
curl -fsSLO "$TEMPLATE_BASE/worker.yaml.sha256"
curl -fsSLO "$TEMPLATE_BASE/worker.yaml.cosign.bundle"

sha256sum -c worker.yaml.sha256
cosign verify-blob \
  --certificate-identity-regexp 'https://github.com/cyntrisec/EphemeralML/.github/workflows/cluster-a-image-release.yml@refs/tags/cluster-a-v[0-9]+(\.[0-9]+)*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle worker.yaml.cosign.bundle \
  worker.yaml
aws cloudformation validate-template --template-body file://worker.yaml
```

## Deploy

For a local self-test that automates deploy + policy/manifest download + local
proxy startup, use the helper script instead of the manual Deploy and Run Proxy
sections:

```bash
bash scripts/aws/start_customer_proxy_v17.sh
```

On success, it writes state to `/tmp/<stack-name>/env.sh`, starts the local
proxy, waits for `/health`, and prints the exact
`scripts/aws/customer_openai_e2e.sh` command to run next. You still need to run
the batch E2E command and the cleanup steps below.

1. In the CloudFormation console, create a stack from the release template's S3
   URL, or build a Quick Create link with the values below. (The website has no
   Deploy to AWS button.)
2. Use these values:
   - `templateURL=https://s3.us-east-1.amazonaws.com/cyntrisec-public-templates-us-east-1/aws/v1.7.1/worker.yaml`
   - `param_ReleaseTag=v1.7` or the template default `ReleaseTag=v1.7`
   - `param_EnclaveImageSha384=<from enclave-measurements.json>`
   - `param_EnclavePcr1Sha384=<from enclave-measurements.json>`
   - `param_EnclavePcr2Sha384=<from enclave-measurements.json>`

If `worker-template.json` includes a non-null `s3_url_with_version`, prefer that
exact URL for `templateURL`. It pins the S3 object version in addition to the
immutable release path. When putting that URL into a CloudFormation Quick Create
link, URL-encode the nested `?versionId=...` query string inside `templateURL`.
3. Fill the visible parameters:
   - `AccessCIDR`
   - `ModelURI`
   - `EvidenceBucketName`
   - `EvidenceReaderPrincipalArn` (optional, see below)
   - `RetentionDays`
   - `InstanceType`

`AccessCIDR` defaults to `192.0.2.0/32`, a non-routable TEST-NET-1 address,
so the worker NLB is closed until the operator explicitly opens it. Set it to
the customer proxy's egress IP, VPN CIDR, or office CIDR. Do not use
`0.0.0.0/0` for a pilot unless the account owner has explicitly accepted the
resource-abuse risk.

Set `EvidenceReaderPrincipalArn` to the customer SOC/compliance IAM role that
must be able to retrieve retained receipt bundles after the worker stack is
deleted. The template grants that principal read access to `policy/*` and
`bundles/*` plus KMS decrypt through S3 on the evidence key. If this is left
empty, bundle download still works during the stack lifetime through the worker
SSM presign path, but post-teardown re-verification from a Splunk
`evidence_bundle_uri` can fail with `kms:Decrypt` `AccessDenied`. The parameter
is new: with a template up to `v1.6`, CloudFormation refuses it.

4. Create the stack and wait for `CREATE_COMPLETE`.

Security-sensitive operators can launch without the website redirect by using
the verified local template:

```bash
aws cloudformation create-stack \
  --stack-name cyntrisec-worker-v17 \
  --template-body file://worker.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameters \
    ParameterKey=AccessCIDR,ParameterValue=<customer-egress-cidr> \
    ParameterKey=ModelURI,ParameterValue=s3://<model-bucket>/<model-prefix> \
    ParameterKey=EvidenceBucketName,ParameterValue=<unique-evidence-bucket> \
    ParameterKey=EvidenceReaderPrincipalArn,ParameterValue=arn:aws:iam::<account-id>:role/<soc-evidence-reader-role> \
    ParameterKey=RetentionDays,ParameterValue=90 \
    ParameterKey=EnclaveImageSha384,ParameterValue=<from enclave-measurements.json> \
    ParameterKey=EnclavePcr1Sha384,ParameterValue=<from enclave-measurements.json> \
    ParameterKey=EnclavePcr2Sha384,ParameterValue=<from enclave-measurements.json>
```

The stack smoke test only checks service liveness: both relay services active,
the enclave watchdog active, one running enclave, and TCP 443 listening.
`CREATE_COMPLETE` does not mean the worker can serve inference. Full inference
validation happens below.

The stack also creates three CloudWatch log groups, `/cyntrisec/<stack-name>/relay`,
`relay-egress` and `enclave`. This release does not ship logs to them: they
stay empty, and the services write to the instance's journal only.

For v1 operator debugging, use SSM and journald on the instance instead of SSH:

```bash
aws ssm start-session --target <worker-instance-id>
sudo journalctl -u cyntrisec-worker-config -u cyntrisec-relay-egress -u cyntrisec-enclave -u cyntrisec-enclave-watchdog -u cyntrisec-relay --since -1h
```

## Run Proxy

From the stack outputs, run `PolicyDownloadCommand`, `ModelManifestDownloadCommand`, then `ProxyCommand`.

`PolicyDownloadCommand` and `ModelManifestDownloadCommand` use direct
`aws s3 cp`. If the local operator identity can create the stack but does not
have `kms:Decrypt` on the stack EvidenceKey, direct download fails with
`AccessDenied`. In that case use the SSM fallback outputs instead:

```bash
# From CloudFormation Outputs:
#   PolicySsmDownloadCommand
#   ModelManifestSsmDownloadCommand
POLICY_SSM_DOWNLOAD_COMMAND="$(aws cloudformation describe-stacks \
  --stack-name <stack-name> \
  --query 'Stacks[0].Outputs[?OutputKey==`PolicySsmDownloadCommand`].OutputValue' \
  --output text)"
MODEL_MANIFEST_SSM_DOWNLOAD_COMMAND="$(aws cloudformation describe-stacks \
  --stack-name <stack-name> \
  --query 'Stacks[0].Outputs[?OutputKey==`ModelManifestSsmDownloadCommand`].OutputValue' \
  --output text)"

printf '%s\n' "$POLICY_SSM_DOWNLOAD_COMMAND"
bash -lc "$POLICY_SSM_DOWNLOAD_COMMAND"
printf '%s\n' "$MODEL_MANIFEST_SSM_DOWNLOAD_COMMAND"
bash -lc "$MODEL_MANIFEST_SSM_DOWNLOAD_COMMAND"
```

The SSM fallback asks the worker instance role to stream the policy/manifest
back through AWS Systems Manager. It avoids granting broad local KMS decrypt
permission to every operator workstation while preserving SSE-KMS on the
evidence bucket.

Expected local listener:

```bash
curl -fsS http://127.0.0.1:4000/health
```

## Inference Smoke

The `cluster-a-v1.7` release image bundles MiniLM for stable first-release measurements, so the smoke uses the OpenAI-compatible embeddings endpoint:

```bash
curl -fsS http://127.0.0.1:4000/v1/embeddings \
  -H 'content-type: application/json' \
  -d '{"model":"stage-0","input":"local pilot smoke"}' \
  -D /tmp/cyntrisec-headers.txt \
  -o /tmp/cyntrisec-response.json
```

Assert:

- HTTP status is `200`.
- `x-cyntrisec-bundle-url` is present.
- `x-cyntrisec-bundle-sha256` is a 64-character lowercase hex string.

## Customer-Style Batch E2E

After the single smoke passes, run the batch harness from a customer laptop or
operator workstation while the local proxy is still listening on `127.0.0.1:4000`:

```bash
bash scripts/aws/customer_openai_e2e.sh \
  --url http://127.0.0.1:4000 \
  --model stage-0 \
  --expected-model stage-0
```

The script sends a batch of OpenAI-format embedding requests, saves every
request/response/header set under `/tmp/cyntrisec-customer-openai-e2e-*` by
default, downloads each emitted S3 bundle, checks the bundle SHA-256 from the
response header, extracts the tarball, verifies `SHA256SUMS`, and runs
`cyntrisec-verify` offline against `air.cbor` + `attestation.cbor`. Pass
`--out-dir evidence/customer-openai-e2e-<date>` only when you intentionally
want a redacted pilot record in the repository.

If direct `aws s3 cp` bundle download fails because the local operator lacks
EvidenceKey decrypt permission, pass the stack `WorkerInstanceId` output:

```bash
WORKER_INSTANCE_ID="$(aws cloudformation describe-stacks \
  --stack-name <stack-name> \
  --query 'Stacks[0].Outputs[?OutputKey==`WorkerInstanceId`].OutputValue' \
  --output text)"

bash scripts/aws/customer_openai_e2e.sh \
  --url http://127.0.0.1:4000 \
  --model stage-0 \
  --expected-model stage-0 \
  --s3-presign-ssm-instance-id "$WORKER_INSTANCE_ID"
```

This generates short-lived HTTPS bundle URLs through SSM and still performs the
offline verification locally.

`--include-chat` is optional. The current `cluster-a-v1.7` image is
embeddings-first, so an unsupported `/v1/chat/completions` response is accepted
unless `--require-chat` is passed.

## Verify Bundle

Fetch the bundle:

```bash
BUNDLE_URL="$(awk 'tolower($1)=="x-cyntrisec-bundle-url:" {print $2}' /tmp/cyntrisec-headers.txt | tr -d '\r')"
BUNDLE_SHA256="$(awk 'tolower($1)=="x-cyntrisec-bundle-sha256:" {print $2}' /tmp/cyntrisec-headers.txt | tr -d '\r')"
aws s3 cp "$BUNDLE_URL" /tmp/cyntrisec.bundle.tar.gz
echo "$BUNDLE_SHA256  /tmp/cyntrisec.bundle.tar.gz" | sha256sum -c -
mkdir -p /tmp/cyntrisec-bundle
tar -xzf /tmp/cyntrisec.bundle.tar.gz -C /tmp/cyntrisec-bundle
(cd /tmp/cyntrisec-bundle && sha256sum -c SHA256SUMS)
cyntrisec-verify /tmp/cyntrisec-bundle/air.cbor \
  --attestation /tmp/cyntrisec-bundle/attestation.cbor \
  --expected-model stage-0 \
  --expected-security-mode production \
  --max-age 0
```

If direct `aws s3 cp "$BUNDLE_URL"` fails on KMS permissions, use the
`BundlePresignCommandTemplate` output or the batch harness option
`--s3-presign-ssm-instance-id`.

The SSM presign fallback depends on the worker instance still existing. For
long-term audit retrieval after stack teardown, the reader identity must be the
same principal configured in `EvidenceReaderPrincipalArn`, or another principal
with equivalent S3 read and KMS decrypt-through-S3 permissions on the retained
evidence bucket and key.

Expected verifier matrix:

- `receipt_signature`: `Verified`
- `policy_match`: `Verified`
- `platform_attestation`: `Verified`
- `model_identity`: `Verified`
- `gpu_attestation`: `NotApplicable` for the Nitro CPU pilot
- `overall_confidential_ai`: `Verified`

## Moving From `v1.6` Or Earlier

Up to `v1.6` the proxy can hand an answer to the wrong request after a caller
has disconnected (see the [changelog](../CHANGELOG.md), 0.3.0). Until you have
moved, restart the proxy container (`docker restart <proxy-container>`) after
every request that its caller gave up.

A `v1.7` proxy and an older worker cannot open a session with each other, nor
the other way round, so both have to be replaced. An update of an existing stack
has not been tested. Install `v1.7` next to the old stack, with an evidence
bucket of its own, start the `v1.7` proxy from the outputs of the new stack, and
then delete the old one (see [Clean Up](#clean-up)). The old evidence bucket and
its key stay.

The vectors of the bundled MiniLM model have changed (see the changelog as
well): embed stored texts again, do not mix old vectors with new ones.

## Clean Up

Deleting the stack removes the worker instance, its network and its roles. By
design it does **not** remove what holds your evidence:

- the evidence bucket (`EvidenceBucketName`) with every stored policy and
  receipt bundle, in all object versions;
- the access policy of that bucket: it refuses requests without TLS and uploads
  that are not encrypted with the evidence key, and it is what lets the
  principal named in `EvidenceReaderPrincipalArn` list and read the bundles
  (a stack made from the `v1.7` template or an earlier one deletes it, see
  below);
- the evidence key and the model key in KMS;
- the three log groups (empty in this release).

Write down what the stack owns before you delete it; the list is gone with the
stack:

```bash
STACK_NAME=<stack-name>
aws cloudformation describe-stack-resources --stack-name "$STACK_NAME" \
  --query "StackResources[?ResourceType=='AWS::S3::Bucket' || ResourceType=='AWS::KMS::Key' || ResourceType=='AWS::Logs::LogGroup'].[ResourceType,PhysicalResourceId]" \
  --output text | tee "retained-${STACK_NAME}.txt"
```

A stack made from the `v1.7` template or an earlier one deletes the access
policy of the evidence bucket together with the stack. The bucket and the
bundles stay, but the principal named in `EvidenceReaderPrincipalArn` loses the
access that the policy gave, and the rules that refuse requests without TLS and
uploads that are not encrypted with the evidence key are gone. For such a
stack, save the policy now and put it back after the stack is deleted:

```bash
EVIDENCE_BUCKET=<the AWS::S3::Bucket name from retained-<stack-name>.txt>
aws s3api get-bucket-policy --bucket "$EVIDENCE_BUCKET" --query Policy --output text \
  > "bucket-policy-${STACK_NAME}.json"
# after the stack is deleted:
aws s3api put-bucket-policy --bucket "$EVIDENCE_BUCKET" \
  --policy "file://bucket-policy-${STACK_NAME}.json"
```

If you do not know which template the stack was made from, save the policy
anyway: putting back a policy that is still there changes nothing.

The other way is to update the stack to the `v1.7.1` template before you delete
it; the policy is then kept like the bucket. An update can also replace the
worker machine, because the template takes Amazon's latest Amazon Linux image
and CloudFormation reads that value again at every update. The update was tried
on a stack that had just been made from the `v1.7` template: the worker machine
stayed and requests kept flowing. It was not tried on an older stack.

Then stop the local proxy and delete the stack:

```bash
docker rm -f <proxy-container>
aws cloudformation delete-stack --stack-name "$STACK_NAME"
aws cloudformation wait stack-delete-complete --stack-name "$STACK_NAME"
```

### Keeping the evidence

Nothing more to do. The evidence key must stay for as long as the bundles have
to be readable: objects in the bucket are encrypted with it, and without the
key nobody can read them. You pay for the stored objects and for the two KMS
keys.

The bucket's lifecycle rule expires a bundle `RetentionDays` after it was
written. The bucket is versioned, so expiry hides the bundle behind a delete
marker; the stored version stays, and is billed, until that version is deleted.

Once the worker is gone, the SSM presign path is gone with it. Bundles are then
read directly from the bucket, by an identity that may read the bucket and
decrypt through S3 with the evidence key: the role named in
`EvidenceReaderPrincipalArn`, or an identity of the account whose IAM policy
allows `s3:GetObject` on the bucket and `kms:Decrypt` on the evidence key (the
key policy delegates to the account's IAM policies).

After the stack is deleted nothing manages the bucket policy and the key policy
any more. To let another principal read the evidence later, add it to both by
hand.

### Removing a test installation completely

This destroys every receipt bundle of the installation and cannot be undone.
Download any bundle you still need first. Take the names from
`retained-<stack-name>.txt`, not from memory.

1. Empty and delete the evidence bucket. The bucket is versioned, so every
   version and delete marker has to go. The S3 console does this with **Empty**
   followed by **Delete**. From the command line (needs `jq`):

   ```bash
   (
     set -euo pipefail
     STACK_NAME=<stack-name>
     EVIDENCE_BUCKET=<the AWS::S3::Bucket name from retained-<stack-name>.txt>

     # Refuse any bucket that is not the one recorded for this stack.
     awk -v bucket="$EVIDENCE_BUCKET" \
       '$1 == "AWS::S3::Bucket" && $2 == bucket { found = 1 } END { exit !found }' \
       "retained-${STACK_NAME}.txt" \
       || { echo "not the evidence bucket of ${STACK_NAME}: '${EVIDENCE_BUCKET}'" >&2; exit 1; }

     work="$(mktemp -d)"
     while :; do
       # One page: at most 1000 versions and delete markers.
       aws s3api list-object-versions --bucket "$EVIDENCE_BUCKET" --no-paginate \
         --query '{Objects: [Versions,DeleteMarkers][][].{Key:Key,VersionId:VersionId}, Quiet: `true`}' \
         --output json > "$work/page.json"
       [ "$(jq '.Objects | length' "$work/page.json")" -gt 0 ] || break
       failed="$(aws s3api delete-objects --bucket "$EVIDENCE_BUCKET" \
         --delete "file://$work/page.json" --query 'length(Errors || `[]`)' --output text)"
       [ "$failed" = "0" ] \
         || { echo "$failed objects could not be deleted; stopping" >&2; exit 1; }
     done
     aws s3api delete-bucket --bucket "$EVIDENCE_BUCKET"
   )
   ```

   If the stack was created with `EnableObjectLock=true`, objects cannot be
   deleted before their retention ends unless your identity holds
   `s3:BypassGovernanceRetention` and passes `--bypass-governance-retention`.
   That is what Object Lock is for; the bucket then stays until the retention
   has passed.

2. Schedule the two KMS keys for deletion. AWS waits at least seven days and
   the keys can be restored during that time; after it, anything encrypted
   with them is unreadable for good.

   ```bash
   aws kms schedule-key-deletion --key-id <AWS::KMS::Key id from retained-<stack-name>.txt> --pending-window-in-days 7
   ```

3. Delete the log groups listed in `retained-<stack-name>.txt`:

   ```bash
   aws logs delete-log-group --log-group-name <AWS::Logs::LogGroup name from retained-<stack-name>.txt>
   ```

## Evidence To Save

- CloudFormation stack events showing `CREATE_COMPLETE`.
- The stack outputs.
- `/tmp/cyntrisec-headers.txt`.
- `/tmp/cyntrisec-response.json`.
- Bundle SHA-256 check output.
- `cyntrisec-verify` output.
- Screenshots of the verifier matrix if this is a customer-facing pilot record.
