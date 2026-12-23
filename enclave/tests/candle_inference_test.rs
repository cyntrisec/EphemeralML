use ephemeral_ml_enclave::candle_engine::CandleInferenceEngine;
use std::fs;
use std::path::Path;

#[test]
fn test_candle_inference_minilm() {
    // Skip if assets are missing (e.g. in CI without network)
    let config_path = "../test_assets/minilm/config.json";
    let weights_path = "../test_assets/minilm/model.safetensors";
    let tokenizer_path = "../test_assets/minilm/tokenizer.json";

    if !Path::new(config_path).exists()
        || !Path::new(weights_path).exists()
        || !Path::new(tokenizer_path).exists()
    {
        println!("Skipping test: model assets not found");
        return;
    }

    let engine = CandleInferenceEngine::new().expect("Failed to create engine");

    let config_json = fs::read(config_path).expect("Failed to read config");
    let weights_safetensors = fs::read(weights_path).expect("Failed to read weights");
    let tokenizer_json = fs::read(tokenizer_path).expect("Failed to read tokenizer");

    let model_id = "minilm-l6-v2";
    engine
        .register_model(
            model_id,
            &config_json,
            &weights_safetensors,
            &tokenizer_json,
        )
        .expect("Failed to register model");

    let input_text = "This is a test sentence for embedding generation.";
    let input_bytes = input_text.as_bytes();

    let output = engine
        .execute_by_id(model_id, input_bytes)
        .expect("Inference failed");

    println!("Embedding size: {}", output.len());
    assert_eq!(output.len(), 384); // MiniLM-L6-v2 has 384-dim embeddings

    // Check for non-zero values to ensure it's not returning all zeros
    let sum: f32 = output.iter().map(|x| x.abs()).sum();
    assert!(sum > 0.0);
    println!("Embedding sum of absolute values: {}", sum);
}

#[derive(serde::Deserialize)]
struct ReferenceVectors {
    weights_sha256: String,
    cases: Vec<ReferenceCase>,
}

#[derive(serde::Deserialize)]
struct ReferenceCase {
    text: String,
    real_tokens: usize,
    vector: Vec<f32>,
}

fn cosine(a: &[f32], b: &[f32]) -> f64 {
    let dot: f64 = a.iter().zip(b).map(|(x, y)| *x as f64 * *y as f64).sum();
    let norm = |v: &[f32]| v.iter().map(|x| (*x as f64).powi(2)).sum::<f64>().sqrt();
    dot / (norm(a) * norm(b))
}

const CONFIG_PATH: &str = "../test_assets/minilm/config.json";
const WEIGHTS_PATH: &str = "../test_assets/minilm/model.safetensors";
const TOKENIZER_PATH: &str = "../test_assets/minilm/tokenizer.json";

/// The reference vectors and the weights they were computed from, or `None`
/// where the weights are not present (the test then skips itself).
fn reference_and_weights() -> Option<(ReferenceVectors, Vec<u8>)> {
    use sha2::{Digest, Sha256};

    if !Path::new(WEIGHTS_PATH).exists() {
        // CI sets this so that a missing download cannot turn the check into
        // a silent pass.
        assert!(
            std::env::var_os("EPHEMERALML_REQUIRE_MODEL_ASSETS").is_none(),
            "EPHEMERALML_REQUIRE_MODEL_ASSETS is set, but {WEIGHTS_PATH} is missing \
             (run scripts/download_model.sh)"
        );
        println!("Skipping test: model weights not found (run scripts/download_model.sh)");
        return None;
    }

    let reference: ReferenceVectors =
        serde_json::from_str(include_str!("fixtures/minilm_reference_vectors.json"))
            .expect("reference vectors should parse");
    assert!(
        reference.cases.iter().any(|case| case.real_tokens < 16)
            && reference.cases.iter().any(|case| case.real_tokens == 128),
        "the cases should cover a short text and one that fills the token limit"
    );

    let weights = fs::read(WEIGHTS_PATH).expect("Failed to read weights");
    assert_eq!(
        hex::encode(Sha256::digest(&weights)),
        reference.weights_sha256,
        "the reference vectors were computed from the original all-MiniLM-L6-v2 weights; \
         {WEIGHTS_PATH} is a different file"
    );
    Some((reference, weights))
}

fn assert_is_the_original_vector(case: &ReferenceCase, output: &[f32]) {
    assert_eq!(output.len(), case.vector.len());

    let largest_difference = output
        .iter()
        .zip(&case.vector)
        .map(|(ours, original)| (ours - original).abs())
        .fold(0.0f32, f32::max);
    let cosine = cosine(output, &case.vector);
    println!(
        "{:>3} tokens: cosine {:.7}, largest difference {:.1e}: {:?}",
        case.real_tokens,
        cosine,
        largest_difference,
        case.text.chars().take(40).collect::<String>()
    );

    assert!(
        cosine > 0.99999 && largest_difference < 1e-4,
        "vector differs from the original model's for {:?}: cosine {cosine:.6}, \
         largest difference {largest_difference:.2e}",
        case.text
    );
}

/// The vectors must be the original model's vectors, not merely vectors.
///
/// `fixtures/minilm_reference_vectors.json` holds vectors computed by PyTorch
/// from the original all-MiniLM-L6-v2 weights with the model card's recipe:
/// the attention mask is given to the model, then mean pooling over the real
/// tokens. The shipped tokenizer pads every text to 128 tokens; an engine that
/// lets the model read that padding returns vectors with a cosine of 0.56 to
/// 0.74 to these references on the short texts below.
#[test]
fn minilm_vectors_match_the_original_model() {
    let Some((reference, weights)) = reference_and_weights() else {
        return;
    };

    let engine = CandleInferenceEngine::new().expect("Failed to create engine");
    engine
        .register_model(
            "minilm-l6-v2",
            &fs::read(CONFIG_PATH).expect("Failed to read config"),
            &weights,
            &fs::read(TOKENIZER_PATH).expect("Failed to read tokenizer"),
        )
        .expect("Failed to register model");

    for case in &reference.cases {
        let output = engine
            .execute_by_id("minilm-l6-v2", case.text.as_bytes())
            .expect("Inference failed");
        assert_is_the_original_vector(case, &output);
    }
}

/// The helper behind `benchmark_baseline` has its own copy of the model call.
/// It is the bare-metal side of the published enclave-against-bare-metal
/// comparison, so it has to give the original model's vectors as well.
#[test]
fn baseline_helper_vectors_match_the_original_model() {
    use candle_core::{DType, Device};
    use candle_transformers::models::bert::{BertModel, Config};
    use ephemeral_ml_common::inference::{bert_var_builder_from_safetensors, run_single_inference};

    let Some((reference, weights)) = reference_and_weights() else {
        return;
    };

    let device = Device::Cpu;
    let config: Config =
        serde_json::from_slice(&fs::read(CONFIG_PATH).expect("Failed to read config"))
            .expect("Failed to parse config");
    let (vb, _naming) = bert_var_builder_from_safetensors(weights, DType::F32, &device)
        .expect("Failed to read the weights");
    let model = BertModel::load(vb, &config).expect("Failed to build the model");
    let tokenizer =
        tokenizers::Tokenizer::from_file(TOKENIZER_PATH).expect("Failed to read tokenizer");

    for case in &reference.cases {
        let output = run_single_inference(&model, &tokenizer, &case.text, &device);
        assert_is_the_original_vector(case, &output);
    }
}
