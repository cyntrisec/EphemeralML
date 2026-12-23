//! Evidence made up from scratch must not verify.
//!
//! The forger needs no Amazon key and no enclave. A home-made certificate
//! authority signs a home-made "enclave" certificate, that certificate signs a
//! document shaped like a Nitro attestation, and the document names the
//! forger's own receipt key. Everything inside is consistent with everything
//! else, so a verifier that takes its trust anchor from the document accepts
//! it. The only acceptable trust anchor is the pinned AWS Nitro root.
//!
//! A separate program, `verify_receipt`, used to build its trust store from
//! the document's own `cabundle` and reported such evidence as valid. It also
//! treated a stale receipt as a warning. It has been removed; these tests keep
//! the remaining verifier honest on both points.

use std::path::{Path, PathBuf};
use std::process::Command;

use ciborium::Value;
use coset::{iana, CborSerializable, CoseSign1Builder, HeaderBuilder};
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::sign::Signer;
use openssl::x509::extension::{BasicConstraints, KeyUsage};
use openssl::x509::{X509NameBuilder, X509};
use sha2::{Digest, Sha256};

use ephemeral_ml_client::receipt_key::extract_key_from_attestation;
use ephemeral_ml_common::receipt_signing::{EnclaveMeasurements, ReceiptSigningKey, SecurityMode};
use ephemeral_ml_common::{AttestationReceipt, AttestationUserData};

/// The genuine AWS Nitro root certificate, as pinned by the verifier.
const AWS_NITRO_ROOT_CA: &[u8] = include_bytes!("../src/aws_nitro_root_ca.der");

fn p384_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

/// A certificate valid from today. Self-signed unless an issuer is given.
fn certificate(
    common_name: &str,
    serial: u32,
    key: &PKey<Private>,
    issuer: Option<(&X509, &PKey<Private>)>,
    is_ca: bool,
) -> X509 {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", common_name).unwrap();
    let name = name.build();

    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    builder.set_subject_name(&name).unwrap();
    builder
        .set_issuer_name(issuer.map(|(cert, _)| cert.subject_name()).unwrap_or(&name))
        .unwrap();
    builder.set_pubkey(key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    if is_ca {
        builder
            .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        builder
            .append_extension(KeyUsage::new().critical().key_cert_sign().build().unwrap())
            .unwrap();
    }
    builder
        .sign(
            issuer.map(|(_, issuer_key)| issuer_key).unwrap_or(key),
            MessageDigest::sha384(),
        )
        .unwrap();
    builder.build()
}

/// ECDSA P-384 signature in the raw `r || s` form COSE uses.
fn es384(key: &PKey<Private>, to_be_signed: &[u8]) -> Vec<u8> {
    let mut signer = Signer::new(MessageDigest::sha384(), key).unwrap();
    signer.update(to_be_signed).unwrap();
    let signature = openssl::ecdsa::EcdsaSig::from_der(&signer.sign_to_vec().unwrap()).unwrap();
    let mut raw = signature.r().to_vec_padded(48).unwrap();
    raw.extend(signature.s().to_vec_padded(48).unwrap());
    raw
}

fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

/// A document shaped like a Nitro attestation, signed by `leaf_key`, that
/// carries `bundle` as its certificate bundle and names `user_data`.
fn nitro_shaped_document(
    leaf: &X509,
    leaf_key: &PKey<Private>,
    bundle: &[Vec<u8>],
    user_data: Vec<u8>,
) -> Vec<u8> {
    let now_ms = ephemeral_ml_common::current_timestamp().unwrap() * 1000;
    let pcrs = Value::Map(
        (0u64..3)
            .map(|index| (Value::Integer(index.into()), Value::Bytes(vec![0x5A; 48])))
            .collect(),
    );
    let document = Value::Map(vec![
        (text("module_id"), text("made-up-outside-any-enclave")),
        (text("digest"), text("SHA384")),
        (text("timestamp"), Value::Integer(now_ms.into())),
        (text("pcrs"), pcrs),
        (text("certificate"), Value::Bytes(leaf.to_der().unwrap())),
        (
            text("cabundle"),
            Value::Array(bundle.iter().cloned().map(Value::Bytes).collect()),
        ),
        (text("public_key"), Value::Null),
        (text("user_data"), Value::Bytes(user_data)),
        (text("nonce"), Value::Null),
    ]);
    let mut payload = Vec::new();
    ciborium::into_writer(&document, &mut payload).unwrap();

    CoseSign1Builder::new()
        .protected(
            HeaderBuilder::new()
                .algorithm(iana::Algorithm::ES384)
                .build(),
        )
        .payload(payload)
        .create_signature(&[], |to_be_signed| es384(leaf_key, to_be_signed))
        .build()
        .to_vec()
        .unwrap()
}

/// The forger's receipt key, and the user data that names it.
fn forger_receipt_key() -> (ReceiptSigningKey, Vec<u8>) {
    let key = ReceiptSigningKey::generate().unwrap();
    let user_data = AttestationUserData::try_new([7; 32], key.public_key_bytes(), 1, vec![])
        .unwrap()
        .to_cbor()
        .unwrap();
    (key, user_data)
}

/// A receipt bound to `document` and correctly signed with `key`.
fn receipt_for(document: &[u8], key: &ReceiptSigningKey, timestamp: u64) -> AttestationReceipt {
    let mut receipt = AttestationReceipt::try_new(
        "made-up-receipt".to_string(),
        1,
        SecurityMode::GatewayOnly,
        EnclaveMeasurements::new(vec![0x5A; 48], vec![0x5A; 48], vec![0x5A; 48]),
        Sha256::digest(document).into(),
        [0x11; 32],
        [0x22; 32],
        "v1".to_string(),
        0,
        "a-model-that-never-ran".to_string(),
        "1.0".to_string(),
        77,
        512,
    )
    .unwrap();
    receipt.execution_timestamp = timestamp;
    receipt.sign(key).unwrap();
    receipt
}

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ephemeralml-forged-attestation-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Run the verifier program; return its exit status and everything it printed.
fn run_verifier(receipt: &Path, extra: &[&str]) -> (Option<i32>, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_ephemeralml-verify"))
        .arg(receipt)
        .args(extra)
        .args(["--plain", "--no-mascot"])
        .output()
        .expect("the verifier program should start");
    let mut printed = String::from_utf8_lossy(&output.stdout).into_owned();
    printed.push_str(&String::from_utf8_lossy(&output.stderr));
    (output.status.code(), printed)
}

/// Home-made authority, home-made leaf, bundle holding the home-made authority.
fn home_made_evidence() -> (Vec<u8>, ReceiptSigningKey) {
    let authority_key = p384_key();
    let authority = certificate("Home-made authority", 1, &authority_key, None, true);
    let leaf_key = p384_key();
    let leaf = certificate(
        "home-made-enclave",
        2,
        &leaf_key,
        Some((&authority, &authority_key)),
        false,
    );
    let (receipt_key, user_data) = forger_receipt_key();
    let document =
        nitro_shaped_document(&leaf, &leaf_key, &[authority.to_der().unwrap()], user_data);
    (document, receipt_key)
}

#[test]
fn home_made_certificate_chain_is_not_trusted() {
    let (document, _) = home_made_evidence();

    let outcome = extract_key_from_attestation(&document, false);
    assert!(
        outcome.is_err(),
        "a chain that ends in a home-made authority must not yield a trusted key"
    );
}

/// The mock switch concerns unsigned test documents only. It must not open a
/// way around the certificate check for a signed document.
#[test]
fn mock_switch_does_not_open_the_signed_path() {
    let (document, _) = home_made_evidence();

    assert!(extract_key_from_attestation(&document, true).is_err());
}

/// Putting the genuine AWS root in front of the home-made authority changes
/// nothing: the genuine root did not sign it.
#[test]
fn genuine_root_in_the_bundle_does_not_vouch_for_a_home_made_authority() {
    let authority_key = p384_key();
    let authority = certificate("Home-made authority", 1, &authority_key, None, true);
    let leaf_key = p384_key();
    let leaf = certificate(
        "home-made-enclave",
        2,
        &leaf_key,
        Some((&authority, &authority_key)),
        false,
    );
    let (_, user_data) = forger_receipt_key();
    let document = nitro_shaped_document(
        &leaf,
        &leaf_key,
        &[AWS_NITRO_ROOT_CA.to_vec(), authority.to_der().unwrap()],
        user_data,
    );

    assert!(extract_key_from_attestation(&document, false).is_err());
}

/// A leaf that claims the genuine root as its issuer but is signed by the
/// forger's key.
#[test]
fn leaf_naming_the_genuine_root_as_issuer_is_not_trusted() {
    let genuine_root = X509::from_der(AWS_NITRO_ROOT_CA).unwrap();
    let forger_key = p384_key();
    let leaf_key = p384_key();
    // Issuer name copied from the genuine root, signature made with the forger's key.
    let leaf = certificate(
        "home-made-enclave",
        2,
        &leaf_key,
        Some((&genuine_root, &forger_key)),
        false,
    );
    let (_, user_data) = forger_receipt_key();
    let document =
        nitro_shaped_document(&leaf, &leaf_key, &[AWS_NITRO_ROOT_CA.to_vec()], user_data);

    assert!(extract_key_from_attestation(&document, false).is_err());
}

#[test]
fn self_signed_leaf_with_an_empty_bundle_is_not_trusted() {
    let leaf_key = p384_key();
    let leaf = certificate("home-made-enclave", 2, &leaf_key, None, false);
    let (_, user_data) = forger_receipt_key();
    let document = nitro_shaped_document(&leaf, &leaf_key, &[], user_data);

    assert!(extract_key_from_attestation(&document, false).is_err());
}

/// The same forgery through the program an auditor runs: a fresh, correctly
/// signed receipt with consistent home-made evidence must not be reported as
/// verified.
#[test]
fn verifier_program_rejects_made_up_evidence() {
    let (document, receipt_key) = home_made_evidence();
    let now = ephemeral_ml_common::current_timestamp().unwrap();
    let receipt = receipt_for(&document, &receipt_key, now - 60);

    let dir = temp_dir();
    let document_path = dir.join("attestation.cbor");
    let receipt_path = dir.join("receipt.json");
    std::fs::write(&document_path, &document).unwrap();
    std::fs::write(&receipt_path, serde_json::to_vec_pretty(&receipt).unwrap()).unwrap();

    let (status, printed) = run_verifier(
        &receipt_path,
        &["--attestation", document_path.to_str().unwrap()],
    );
    std::fs::remove_dir_all(&dir).ok();

    assert_ne!(status, Some(0), "made-up evidence was accepted:\n{printed}");
    assert!(
        printed.contains("not authentic"),
        "the refusal should say the attestation is not authentic:\n{printed}"
    );
}

/// A stale receipt is invalid, not a warning: the program must not exit 0.
#[test]
fn verifier_program_rejects_a_stale_receipt() {
    let key = ReceiptSigningKey::generate().unwrap();
    // 1 January 2020, correctly signed.
    let receipt = receipt_for(b"any attestation bytes", &key, 1_577_836_800);

    let dir = temp_dir();
    let receipt_path = dir.join("receipt.json");
    std::fs::write(&receipt_path, serde_json::to_vec_pretty(&receipt).unwrap()).unwrap();

    let public_key = hex::encode(key.public_key_bytes());
    let (status, printed) = run_verifier(&receipt_path, &["--public-key", &public_key]);
    std::fs::remove_dir_all(&dir).ok();

    assert_eq!(
        status,
        Some(1),
        "a stale receipt must be invalid:\n{printed}"
    );
}

/// Control for the test above: the same receipt, dated now, is accepted. So
/// the stale one is refused for its age and for nothing else.
#[test]
fn verifier_program_accepts_the_same_receipt_when_fresh() {
    let key = ReceiptSigningKey::generate().unwrap();
    let now = ephemeral_ml_common::current_timestamp().unwrap();
    let receipt = receipt_for(b"any attestation bytes", &key, now - 60);

    let dir = temp_dir();
    let receipt_path = dir.join("receipt.json");
    std::fs::write(&receipt_path, serde_json::to_vec_pretty(&receipt).unwrap()).unwrap();

    let public_key = hex::encode(key.public_key_bytes());
    let (status, printed) = run_verifier(&receipt_path, &["--public-key", &public_key]);
    std::fs::remove_dir_all(&dir).ok();

    assert_eq!(
        status,
        Some(0),
        "the control receipt should verify:\n{printed}"
    );
}
