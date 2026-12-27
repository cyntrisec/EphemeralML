pub mod air_receipt;
pub mod air_verify;
pub mod audit;
pub mod cbor;
pub mod cyntrisec_policy;
pub mod egress_client;
pub mod egress_protocol;
pub mod error;
#[cfg(feature = "inference")]
pub mod inference;
pub mod kms_proxy;
pub mod metrics;
pub mod model_manifest;
pub mod model_registry;
pub mod platform_evidence;
pub mod receipt_signing;
pub mod receipt_verify;
pub mod storage_protocol;
pub mod transport_types;
pub mod types;
pub mod ui;
pub mod util;
pub mod validation;
pub mod verification_report;
pub mod worker_protocol;
pub mod worker_user_data;

// Re-export commonly used types and errors
pub use error::{
    ClientError, ClientResult, EnclaveError, EnclaveResult, EphemeralError, HostError, HostResult,
    Result,
};

pub use types::{
    AttestationDocument, AuditEventType, AuditLogEntry, AuditSeverity, PcrMeasurements,
};

pub use kms_proxy::{
    kms_hpke_info, KmsProxyErrorCode, KmsProxyRequestEnvelope, KmsProxyResponseEnvelope,
    KmsRecipientAttestationEvidence, KmsReleaseEvidence, KmsRequest, KmsResponse,
};
pub use model_manifest::{ModelIdentity, ModelManifest};
pub use platform_evidence::{
    CloudEvidenceSummary, CpuEvidenceSummary, EvidenceBinding, EvidenceVerifierSummary,
    GpuEvidenceHashes, GpuEvidenceSummary, MeasurementEntry, PlatformEvidenceBundle,
    PLATFORM_EVIDENCE_V1,
};

pub use receipt_signing::{
    AttestationReceipt, AttestationUserData, DestroyAction, DestroyEvidence, EnclaveMeasurements,
    ReceiptBinding, ReceiptSigningKey, SecurityMode,
};

pub use transport_types::{
    cs_attestation_challenge, cs_transport_audience, is_cs_transport_audience,
    tdx_reportdata_binding, ConnectionState, CsTransportAttestation, EphemeralUserData,
    CS_AUDIENCE_MAX_BYTES, CS_TDX_PLATFORM, CS_TRANSPORT_AUDIENCE_PREFIX,
};

pub use util::{api_key_matches, compute_full_jitter_backoff, constant_time_eq, estimate_tokens};
pub use validation::{InputValidator, ValidationError, ValidationLimits};

pub use verification_report::{
    default_verification_limitations, AwsNitroEvidence, AzureSnpEvidence, CloudCorrelation,
    ComponentResult, DeploymentSummary, EvidenceBundleSummary, FileDigest, GcpTdxEvidence,
    Limitation, MeasurementSummary, NvidiaGpuCcEvidence, PlatformEvidenceSummary, PolicySummary,
    ReceiptEvidenceSummary, ReleaseSummary, ReportCheck, ReportCheckStatus, ReportStatus,
    ReportType, RuntimePassportRef, RuntimePassportV1, RuntimeSummary, VerificationReportV1,
    VerifierSummary, RUNTIME_PASSPORT_V1, VERIFICATION_REPORT_V1,
};

pub use cyntrisec_policy::CyntrisecPolicy;
pub use egress_client::EgressClient;
pub use egress_protocol::{
    EgressError, EgressOkResponse, EgressRequest, EgressResponse, KmsDecryptRequest,
    KmsDecryptResponse, S3PutObjectRequest, S3PutObjectResponse, EGRESS_PROTOCOL_VERSION,
};
pub use receipt_verify::{verify_receipt, CheckResults, CheckStatus, VerifyOptions, VerifyResult};
pub use worker_protocol::{
    InferenceHandlerInput, InferenceHandlerOutput, WorkerInferenceError, WorkerResponse,
};
pub use worker_user_data::{WorkerAttestationUserData, WORKER_ATTESTATION_USER_DATA_V1};

/// Generate a new UUID v4 string
pub fn generate_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Get current Unix timestamp.
///
/// Returns an error if the system clock is before the Unix epoch (practically
/// impossible, but avoids silent fallback to 0 via `unwrap_or_default`).
pub fn current_timestamp() -> Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| EphemeralError::Internal("system clock before Unix epoch".to_string()))
}

/// Generate a cryptographically secure random nonce
pub fn generate_nonce() -> [u8; 12] {
    use rand::rngs::OsRng;
    use rand::RngCore;

    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pcr_measurements_validation() {
        let pcr = PcrMeasurements::new(vec![0u8; 48], vec![1u8; 48], vec![2u8; 48]);
        assert!(pcr.is_valid());

        let invalid_pcr = PcrMeasurements::new(vec![0u8; 32], vec![1u8; 48], vec![2u8; 48]);
        assert!(!invalid_pcr.is_valid());
    }

    #[test]
    fn test_utility_functions() {
        let id = generate_id();
        assert!(!id.is_empty());

        let timestamp = current_timestamp().unwrap();
        assert!(timestamp > 0);
    }
}
