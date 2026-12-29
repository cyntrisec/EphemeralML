#!/usr/bin/env bash
# Regression test for deploy/aws/v1/worker.yaml: the evidence reader must be
# able to decrypt what it is allowed to read.
#
# The evidence bucket encrypts with a KMS key and has S3 Bucket Keys enabled.
# With Bucket Keys, S3 presents the *bucket* ARN as the KMS encryption context
# (arn:aws:s3:::<bucket>), not the object ARN (arn:aws:s3:::<bucket>/<key>).
# A key policy that allows the reader only for "<bucket>/*" therefore refuses
# every read with "AccessDenied ... kms:Decrypt". This happened: the reader
# named at install time could not read a single retained bundle.
#
# Usage: bash scripts/aws/test_worker_template.sh [path/to/worker.yaml]
set -euo pipefail

TEMPLATE="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/deploy/aws/v1/worker.yaml}"
[[ -f "$TEMPLATE" ]] || { echo "FAIL: template not found: $TEMPLATE" >&2; exit 2; }

FAIL=0
pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAIL=$((FAIL + 1)); }

# The reader's key-policy statement: from its Sid to the end of its !If branch.
statement="$(awk '
    /Sid: AllowEvidenceReaderDecryptViaS3/ { inside = 1 }
    inside { print }
    inside && /- !Ref AWS::NoValue/ { exit }
' "$TEMPLATE")"

if [[ -z "$statement" ]]; then
    fail "key policy statement AllowEvidenceReaderDecryptViaS3 not found"
else
    pass "key policy statement AllowEvidenceReaderDecryptViaS3 found"

    if grep -q 'kms:EncryptionContext:aws:s3:arn' <<<"$statement"; then
        # shellcheck disable=SC2016  # literal CloudFormation placeholders, not shell variables
        bucket_form='^[[:space:]]*(-[[:space:]]+|kms:EncryptionContext:aws:s3:arn:[[:space:]]+)!Sub arn:\$\{AWS::Partition\}:s3:::\$\{EvidenceBucketName\}[[:space:]]*$'
        if grep -q 'BucketKeyEnabled: true' "$TEMPLATE"; then
            if grep -Eq "$bucket_form" <<<"$statement"; then
                pass "reader may decrypt with the bucket ARN as encryption context (Bucket Keys are on)"
            else
                fail "Bucket Keys are on, but the reader is allowed only for object ARNs: S3 presents the bucket ARN, every read is refused"
            fi
        else
            pass "Bucket Keys are off: the object ARN is the encryption context"
        fi
    else
        pass "reader statement does not restrict the encryption context"
    fi

    if grep -q 'kms:ViaService' <<<"$statement"; then
        pass "reader may use the key only through S3"
    else
        fail "reader statement lost its kms:ViaService restriction"
    fi
fi

# What decides who may read the evidence has to live as long as the evidence.
# The bucket and its key are kept when the stack is deleted. A bucket policy
# without DeletionPolicy: Retain is deleted with the stack: the reader named at
# install time can then no longer list or read the bundles, and the Deny rules
# (TLS only, the evidence key only) are gone from a bucket that still holds data.
resource_block() {
    awk -v name="$1" '
        $0 ~ "^  " name ":[[:space:]]*$" { inside = 1; print; next }
        inside && /^  [A-Za-z0-9]+:[[:space:]]*$/ { exit }
        inside && /^[A-Za-z]/ { exit }
        inside { print }
    ' "$TEMPLATE"
}

for resource in EvidenceBucket EvidenceKey EvidenceBucketPolicy; do
    block="$(resource_block "$resource")"
    if [[ -z "$block" ]]; then
        fail "resource $resource not found"
        continue
    fi
    for attribute in DeletionPolicy UpdateReplacePolicy; do
        if grep -Eq "^    ${attribute}:[[:space:]]+Retain[[:space:]]*$" <<<"$block"; then
            pass "$resource is kept when the stack is deleted or the resource is replaced ($attribute)"
        else
            fail "$resource has no '$attribute: Retain': it goes with the stack while the evidence stays"
        fi
    done
done

if [[ "$FAIL" -gt 0 ]]; then
    echo "worker template: $FAIL check(s) failed"
    exit 1
fi
echo "worker template: all checks passed"
