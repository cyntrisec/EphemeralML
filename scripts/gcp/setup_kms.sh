#!/usr/bin/env bash
# setup_kms.sh — Create or update GCP infrastructure for attestation-bound model release.
#
# Creates or updates:
#   - KMS keyring + symmetric key for model DEK wrapping
#   - Workload Identity Pool + OIDC provider for Confidential Space attestation.
#     The provider accepts only tokens from the production Confidential Space
#     image (swname CONFIDENTIAL_SPACE with the STABLE support attribute), with
#     hardware debug disabled since boot, on an Intel TDX machine (hwmodel
#     GCP_INTEL_TDX), issued in this project. Tokens from the Confidential Space
#     debug image, and from machines of another type, are rejected.
#   - Decrypt permission on the key:
#       IMAGE_DIGEST            -> only principalSet://.../attribute.image_digest/<digest>
#       --allow-broad-binding   -> every workload that passes the provider condition,
#                                  any container image (development only)
#   - Data Access (DATA_READ) audit logs for Cloud KMS in the project, so that
#     decrypt calls are recorded. Google keeps them off by default.
#   - GCS bucket for encrypted models
# Then it reads the resulting state back (the provider's condition, issuer,
# allowed audiences and attribute mapping, the decrypt bindings of the key, the
# audit logs) and exits non-zero if a check fails.
#
# Usage:
#   bash scripts/gcp/setup_kms.sh [PROJECT_ID] [REGION] (IMAGE_DIGEST | --allow-broad-binding) [--key NAME]
#
# Defaults: PROJECT_ID=$EPHEMERALML_GCP_PROJECT, $GOOGLE_CLOUD_PROJECT or "ephemeralml";
# REGION="us-central1".
#
# --key NAME sets up another key of the same keyring instead of the default
# "model-dek"; the decrypt permission is then granted on that key only. The
# end-to-end scripts use it for their own test key, so that a test run does not
# change who may use the default key.
#
# Re-running on an existing project migrates it: the existing provider gets the
# condition, and, when IMAGE_DIGEST is given, the pool-wide decrypt binding left
# by earlier versions of this script is removed.
#
# Earlier versions tried to pin the image with the IAM condition
# `attribute.image_digest == '<digest>'`. Cloud IAM rejects that expression
# ("undeclared reference to 'attribute.image_digest'") and the error was
# suppressed, so no image pin was ever created.
#
# Set EPHEMERALML_SKIP_KMS_AUDIT_LOG_SETUP=true if audit logging is managed
# centrally; the final check then only warns when DATA_READ is not enabled
# on the project.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
# shellcheck source=lib.sh
source "${SCRIPT_DIR}/lib.sh"
gcp_source_env_file "${PROJECT_DIR}"
gcp_export_env_aliases

PROJECT="${1:-${EPHEMERALML_GCP_PROJECT:-${GOOGLE_CLOUD_PROJECT:-ephemeralml}}}"
REGION="${2:-us-central1}"
THIRD_ARG="${3:-}"
IMAGE_DIGEST=""
if [[ "${THIRD_ARG}" == "--allow-broad-binding" ]]; then
    :   # development: decrypt for every workload that passes the provider condition
elif [[ -n "${THIRD_ARG}" ]]; then
    IMAGE_DIGEST="${THIRD_ARG}"
    if [[ ! "${IMAGE_DIGEST}" =~ ^sha256:[0-9a-f]{64}$ ]]; then
        echo "ERROR: IMAGE_DIGEST must be sha256:<64 lowercase hex chars>, got '${IMAGE_DIGEST}'." >&2
        exit 1
    fi
else
    echo "ERROR: IMAGE_DIGEST is required for the KMS IAM binding." >&2
    echo "       Usage: bash scripts/gcp/setup_kms.sh PROJECT REGION sha256:DIGEST" >&2
    echo "       For development, pass --allow-broad-binding instead of a digest." >&2
    exit 1
fi
KEY="model-dek"
shift "$(( $# < 3 ? $# : 3 ))"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --key)
            if [[ $# -lt 2 ]]; then
                echo "ERROR: --key needs a key name." >&2
                exit 1
            fi
            KEY="$2"
            shift 2 ;;
        *)
            echo "ERROR: unexpected argument '$1'." >&2
            echo "       Usage: bash scripts/gcp/setup_kms.sh PROJECT REGION (sha256:DIGEST | --allow-broad-binding) [--key NAME]" >&2
            exit 1 ;;
    esac
done
if [[ ! "${KEY}" =~ ^[A-Za-z0-9_-]{1,63}$ ]]; then
    echo "ERROR: --key must be 1 to 63 letters, digits, '_' or '-', got '${KEY}'." >&2
    exit 1
fi
SKIP_AUDIT_LOG_SETUP="${EPHEMERALML_SKIP_KMS_AUDIT_LOG_SETUP:-false}"

KEYRING="ephemeralml"
POOL="ephemeralml-pool"
PROVIDER="ephemeralml-tdx"
BUCKET="ephemeralml-models-${PROJECT}"
ISSUER="https://confidentialcomputing.googleapis.com"
DECRYPT_ROLE="roles/cloudkms.cryptoKeyDecrypter"
ATTRIBUTE_MAPPING="google.subject=assertion.sub,attribute.image_digest=assertion.submods.container.image_digest,attribute.gpu_cc_mode=assertion.submods.nvidia_gpu.cc_mode"
# The debug image carries no STABLE support attribute and reports dbgstat "enabled";
# the production image reports STABLE and "disabled-since-boot".
# Google's token reference lists further hardware models for this issuer, among
# them GCP_SHIELDED_VM, a machine type without memory encryption. deploy.sh starts
# Intel TDX machines; their tokens say GCP_INTEL_TDX on CPU and on GPU machine types.
ATTRIBUTE_CONDITION="assertion.swname == 'CONFIDENTIAL_SPACE' && 'STABLE' in assertion.submods.confidential_space.support_attributes && assertion.dbgstat == 'disabled-since-boot' && assertion.hwmodel == 'GCP_INTEL_TDX' && assertion.submods.gce.project_id == '${PROJECT}'"

# Never wait for an interactive prompt.
gc() { CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud "$@"; }

echo "=== EphemeralML KMS + WIP Setup ==="
echo "  Project:  ${PROJECT}"
echo "  Region:   ${REGION}"
echo "  Keyring:  ${KEYRING}"
echo "  Key:      ${KEY}"
echo "  Pool:     ${POOL}"
echo "  Provider: ${PROVIDER}"
echo "  Bucket:   ${BUCKET}"
if [[ -n "${IMAGE_DIGEST}" ]]; then
    echo "  Decrypt:  container image ${IMAGE_DIGEST} only"
else
    echo "  Decrypt:  any container image (--allow-broad-binding, development only)"
fi
echo ""

if ! gcp_require_project_access "${PROJECT}" "non-interactive gcloud access"; then
    exit 1
fi
PROJECT_NUMBER="$(gc projects describe "${PROJECT}" --format='value(projectNumber)')"
WIP_AUDIENCE="//iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL}/providers/${PROVIDER}"
POOL_PRINCIPALS="principalSet://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL}"
POOL_WIDE_MEMBER="${POOL_PRINCIPALS}/*"
KMS_KEY_RESOURCE="projects/${PROJECT}/locations/${REGION}/keyRings/${KEYRING}/cryptoKeys/${KEY}"

decrypt_members() {
    gc kms keys get-iam-policy "${KEY}" \
        --project="${PROJECT}" --location="${REGION}" --keyring="${KEYRING}" \
        --flatten="bindings[].members" \
        --filter="bindings.role=${DECRYPT_ROLE}" \
        --format="value(bindings.members)"
}

# 1. KMS keyring + symmetric key
echo "[1/6] KMS keyring and key..."
if gc kms keyrings describe "${KEYRING}" --project="${PROJECT}" --location="${REGION}" >/dev/null 2>&1; then
    echo "  Keyring exists"
else
    gc kms keyrings create "${KEYRING}" --project="${PROJECT}" --location="${REGION}"
fi
if gc kms keys describe "${KEY}" --project="${PROJECT}" --location="${REGION}" --keyring="${KEYRING}" >/dev/null 2>&1; then
    echo "  Key exists"
else
    gc kms keys create "${KEY}" --project="${PROJECT}" --location="${REGION}" \
        --keyring="${KEYRING}" --purpose=encryption
fi
echo "  KMS key: ${KMS_KEY_RESOURCE}"

# 2. Workload Identity Pool
echo "[2/6] Workload Identity Pool..."
POOL_STATE="$(gc iam workload-identity-pools describe "${POOL}" --project="${PROJECT}" \
    --location=global --format='value(state)' 2>/dev/null || true)"
case "${POOL_STATE}" in
    ACTIVE)
        echo "  Pool exists" ;;
    DELETED)
        gc iam workload-identity-pools undelete "${POOL}" --project="${PROJECT}" --location=global ;;
    "")
        gc iam workload-identity-pools create "${POOL}" --project="${PROJECT}" --location=global \
            --display-name="EphemeralML TDX Attestation Pool" ;;
    *)
        echo "ERROR: unexpected state '${POOL_STATE}' of pool ${POOL}." >&2
        exit 1 ;;
esac

# 3. OIDC provider: Confidential Space production image only
# The provider accepts the pool audience and no other. The workload shows its
# clients a token with another audience ("ephemeralml-transport:" followed by the
# pool audience). Never list that one here: every client receives such a token.
echo "[3/6] OIDC provider for Confidential Space (production image only)..."
PROVIDER_FLAGS=(
    --issuer-uri="${ISSUER}"
    --allowed-audiences="${WIP_AUDIENCE}"
    --attribute-mapping="${ATTRIBUTE_MAPPING}"
    --attribute-condition="${ATTRIBUTE_CONDITION}"
)
PROVIDER_STATE="$(gc iam workload-identity-pools providers describe "${PROVIDER}" \
    --project="${PROJECT}" --location=global --workload-identity-pool="${POOL}" \
    --format='value(state)' 2>/dev/null || true)"
case "${PROVIDER_STATE}" in
    ACTIVE)
        echo "  Provider exists — applying the current issuer, audience, mapping and condition"
        gc iam workload-identity-pools providers update-oidc "${PROVIDER}" \
            --project="${PROJECT}" --location=global --workload-identity-pool="${POOL}" \
            "${PROVIDER_FLAGS[@]}" ;;
    DELETED)
        gc iam workload-identity-pools providers undelete "${PROVIDER}" \
            --project="${PROJECT}" --location=global --workload-identity-pool="${POOL}"
        gc iam workload-identity-pools providers update-oidc "${PROVIDER}" \
            --project="${PROJECT}" --location=global --workload-identity-pool="${POOL}" \
            "${PROVIDER_FLAGS[@]}" ;;
    "")
        gc iam workload-identity-pools providers create-oidc "${PROVIDER}" \
            --project="${PROJECT}" --location=global --workload-identity-pool="${POOL}" \
            "${PROVIDER_FLAGS[@]}" ;;
    *)
        echo "ERROR: unexpected state '${PROVIDER_STATE}' of provider ${PROVIDER}." >&2
        exit 1 ;;
esac
echo "  WIP audience: ${WIP_AUDIENCE}"
echo "  Attribute condition: ${ATTRIBUTE_CONDITION}"

# 4. Decrypt permission on the key
echo "[4/6] Decrypt permission on the model key..."
if [[ -n "${IMAGE_DIGEST}" ]]; then
    IMAGE_MEMBER="${POOL_PRINCIPALS}/attribute.image_digest/${IMAGE_DIGEST}"
    gc kms keys add-iam-policy-binding "${KEY}" \
        --project="${PROJECT}" --location="${REGION}" --keyring="${KEYRING}" \
        --member="${IMAGE_MEMBER}" --role="${DECRYPT_ROLE}" >/dev/null
    echo "  Granted to: ${IMAGE_MEMBER}"
    if decrypt_members | grep -Fxq "${POOL_WIDE_MEMBER}"; then
        echo "  Removing the pool-wide decrypt binding left by an earlier setup: ${POOL_WIDE_MEMBER}"
        gc kms keys remove-iam-policy-binding "${KEY}" \
            --project="${PROJECT}" --location="${REGION}" --keyring="${KEYRING}" \
            --member="${POOL_WIDE_MEMBER}" --role="${DECRYPT_ROLE}" >/dev/null
    fi
else
    echo "  WARNING: --allow-broad-binding — decrypt for every container image that runs on the"
    echo "           production Confidential Space image in this project. Development only;"
    echo "           do not use on a key that protects anything but public test models."
    gc kms keys add-iam-policy-binding "${KEY}" \
        --project="${PROJECT}" --location="${REGION}" --keyring="${KEYRING}" \
        --member="${POOL_WIDE_MEMBER}" --role="${DECRYPT_ROLE}" >/dev/null
    echo "  Granted to: ${POOL_WIDE_MEMBER}"
fi

# 5. Data Access audit logs for Cloud KMS
echo "[5/6] Cloud KMS Data Access (DATA_READ) audit logs..."
POLICY_DIR="$(mktemp -d)"
trap 'rm -rf "${POLICY_DIR}"' EXIT

kms_data_read_enabled() {
    gc projects get-iam-policy "${PROJECT}" --format=json > "${POLICY_DIR}/check.json"
    python3 - "${POLICY_DIR}/check.json" <<'PY'
import json, sys
policy = json.load(open(sys.argv[1]))
for config in policy.get("auditConfigs", []):
    if config.get("service") in ("cloudkms.googleapis.com", "allServices"):
        if any(c.get("logType") == "DATA_READ" for c in config.get("auditLogConfigs", [])):
            sys.exit(0)
sys.exit(1)
PY
}

if kms_data_read_enabled; then
    echo "  Already enabled"
elif [[ "${SKIP_AUDIT_LOG_SETUP}" == "true" ]]; then
    echo "  Skipped (EPHEMERALML_SKIP_KMS_AUDIT_LOG_SETUP=true)"
else
    gc projects get-iam-policy "${PROJECT}" --format=json > "${POLICY_DIR}/policy.json"
    # Only auditConfigs changes; bindings and etag are carried over unchanged, and
    # the etag makes the update fail instead of overwriting a concurrent change.
    python3 - "${POLICY_DIR}/policy.json" "${POLICY_DIR}/policy.new.json" <<'PY'
import json, sys
src, dst = sys.argv[1], sys.argv[2]
policy = json.load(open(src))
before = json.dumps(policy.get("bindings", []), sort_keys=True)
configs = policy.setdefault("auditConfigs", [])
entry = next((c for c in configs if c.get("service") == "cloudkms.googleapis.com"), None)
if entry is None:
    entry = {"service": "cloudkms.googleapis.com", "auditLogConfigs": []}
    configs.append(entry)
entry.setdefault("auditLogConfigs", []).append({"logType": "DATA_READ"})
assert json.dumps(policy.get("bindings", []), sort_keys=True) == before
json.dump(policy, open(dst, "w"))
PY
    gc projects set-iam-policy "${PROJECT}" "${POLICY_DIR}/policy.new.json" >/dev/null
    echo "  Enabled for cloudkms.googleapis.com"
fi

# 6. GCS bucket
echo "[6/6] GCS bucket..."
if gc storage buckets describe "gs://${BUCKET}" --project="${PROJECT}" >/dev/null 2>&1; then
    echo "  Bucket exists"
else
    gc storage buckets create "gs://${BUCKET}" --project="${PROJECT}" --location="${REGION}" \
        --uniform-bucket-level-access
fi

# Check the resulting state
echo ""
echo "=== Checking the resulting state ==="
FAILED=0
ok()   { echo "  OK    $*"; }
bad()  { echo "  FAIL  $*"; FAILED=1; }
warn() { echo "  WARN  $*"; }

# Everything step 3 wrote is read back and compared, not only the condition: a
# provider that also lists another audience, trusts another issuer or takes the
# image digest from another claim would release the key to tokens that this
# setup does not mean. The audiences are compared as a whole list.
gc iam workload-identity-pools providers describe "${PROVIDER}" \
    --project="${PROJECT}" --location=global --workload-identity-pool="${POOL}" \
    --format=json > "${POLICY_DIR}/provider.json"
PROVIDER_REPORT="$(python3 - "${POLICY_DIR}/provider.json" "${ATTRIBUTE_CONDITION}" \
    "${ISSUER}" "${WIP_AUDIENCE}" "${ATTRIBUTE_MAPPING}" "${PROJECT}" <<'PY'
import json, sys
path, condition, issuer, audience, mapping, project = sys.argv[1:7]
provider = json.load(open(path))
oidc = provider.get("oidc") or {}

def report(same, good, wrong):
    print(("OK\t" + good) if same else ("FAIL\t" + wrong))

actual = provider.get("attributeCondition") or ""
report(actual == condition,
       "provider accepts only the production Confidential Space image without debug, "
       f"on an Intel TDX machine, in {project}",
       f"provider condition is '{actual}', expected '{condition}'")

actual = oidc.get("issuerUri") or ""
report(actual == issuer,
       f"provider trusts tokens of {issuer} only",
       f"provider issuer is '{actual}', expected '{issuer}'")

actual = sorted(oidc.get("allowedAudiences") or [])
report(actual == [audience],
       "provider accepts the pool audience and no other",
       f"provider allowed audiences are {json.dumps(actual)}, expected {json.dumps([audience])}")

expected = dict(item.split("=", 1) for item in mapping.split(","))
actual = provider.get("attributeMapping") or {}
report(actual == expected,
       "provider maps the subject, the image digest and the GPU mode from the expected claims",
       f"provider attribute mapping is {json.dumps(actual, sort_keys=True)}, "
       f"expected {json.dumps(expected, sort_keys=True)}")
PY
)"
while IFS=$'\t' read -r verdict text; do
    case "${verdict}" in
        OK)   ok "${text}" ;;
        FAIL) bad "${text}" ;;
        *)    bad "the provider check gave no result (${verdict:-nothing})" ;;
    esac
done <<< "${PROVIDER_REPORT}"

MEMBERS="$(decrypt_members)"
if [[ -n "${IMAGE_DIGEST}" ]]; then
    if grep -Fxq "${IMAGE_MEMBER}" <<< "${MEMBERS}"; then
        ok "decrypt granted to container image ${IMAGE_DIGEST}"
    else
        bad "decrypt binding for ${IMAGE_MEMBER} not found"
    fi
    if grep -Fxq "${POOL_WIDE_MEMBER}" <<< "${MEMBERS}"; then
        bad "pool-wide decrypt binding still present: ${POOL_WIDE_MEMBER}"
    else
        ok "no pool-wide decrypt binding"
    fi
elif grep -Fxq "${POOL_WIDE_MEMBER}" <<< "${MEMBERS}"; then
    warn "pool-wide decrypt binding present (--allow-broad-binding, development only)"
else
    bad "pool-wide decrypt binding not found"
fi
# A digest given earlier keeps its permission, so that two versions of the image
# can run side by side during a change-over. Nothing is taken away here: which
# of the other entries are still wanted is for the operator to say.
while IFS= read -r member; do
    [[ -z "${member}" || "${member}" == "${POOL_WIDE_MEMBER}" ]] && continue
    [[ -n "${IMAGE_DIGEST}" && "${member}" == "${IMAGE_MEMBER}" ]] && continue
    if [[ "${member}" == "${POOL_PRINCIPALS}/attribute.image_digest/"* ]]; then
        warn "decrypt also granted to another container image: ${member#"${POOL_PRINCIPALS}/attribute.image_digest/"}"
        echo "        to take it away: gcloud kms keys remove-iam-policy-binding ${KEY} --project=${PROJECT} --location=${REGION} --keyring=${KEYRING} --role=${DECRYPT_ROLE} --member='${member}'"
    else
        warn "decrypt also granted outside the attested pool: ${member}"
    fi
done <<< "${MEMBERS}"

if kms_data_read_enabled; then
    ok "Cloud KMS DATA_READ audit logs enabled on the project"
elif [[ "${SKIP_AUDIT_LOG_SETUP}" == "true" ]]; then
    warn "Cloud KMS DATA_READ audit logs not enabled on the project (setup skipped; check organization-level settings)"
else
    bad "Cloud KMS DATA_READ audit logs not enabled on the project"
fi

if [[ "${FAILED}" -ne 0 ]]; then
    echo ""
    echo "ERROR: the resulting state does not match the expected setup (see FAIL lines above)." >&2
    exit 1
fi

echo ""
echo "=== Setup Complete ==="
echo ""
echo "Export these for server invocation:"
echo "  export GCP_KMS_KEY=${KMS_KEY_RESOURCE}"
echo "  export GCP_WIP_AUDIENCE=${WIP_AUDIENCE}"
echo "  export GCP_BUCKET=${BUCKET}"
