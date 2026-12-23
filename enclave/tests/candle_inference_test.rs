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
    use sha2::{Digest, Sha256};

    let config_path = "../test_assets/minilm/config.json";
    let weights_path = "../test_assets/minilm/model.safetensors";
    let tokenizer_path = "../test_assets/minilm/tokenizer.json";

    if !Path::new(weights_path).exists() {
        // CI sets this so that a missing download cannot turn the check into
        // a silent pass.
        assert!(
            std::env::var_os("EPHEMERALML_REQUIRE_MODEL_ASSETS").is_none(),
            "EPHEMERALML_REQUIRE_MODEL_ASSETS is set, but {weights_path} is missing \
             (run scripts/download_model.sh)"
        );
        println!("Skipping test: model weights not found (run scripts/download_model.sh)");
        return;
    }

    let reference: ReferenceVectors =
        serde_json::from_str(include_str!("fixtures/minilm_reference_vectors.json"))
            .expect("reference vectors should parse");

    let weights = fs::read(weights_path).expect("Failed to read weights");
    assert_eq!(
        hex::encode(Sha256::digest(&weights)),
        reference.weights_sha256,
        "the reference vectors were computed from the original all-MiniLM-L6-v2 weights; \
         {weights_path} is a different file"
    );

    let engine = CandleInferenceEngine::new().expect("Failed to create engine");
    engine
        .register_model(
            "minilm-l6-v2",
            &fs::read(config_path).expect("Failed to read config"),
            &weights,
            &fs::read(tokenizer_path).expect("Failed to read tokenizer"),
        )
        .expect("Failed to register model");

    assert!(
        reference.cases.iter().any(|case| case.real_tokens < 16)
            && reference.cases.iter().any(|case| case.real_tokens == 128),
        "the cases should cover a short text and one that fills the token limit"
    );

    for case in &reference.cases {
        let output = engine
            .execute_by_id("minilm-l6-v2", case.text.as_bytes())
            .expect("Inference failed");
        assert_eq!(output.len(), case.vector.len());

        let largest_difference = output
            .iter()
            .zip(&case.vector)
            .map(|(ours, original)| (ours - original).abs())
            .fold(0.0f32, f32::max);
        let cosine = cosine(&output, &case.vector);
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
}
