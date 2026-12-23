use crate::{EnclaveError, EphemeralError, Result};
use candle_core::{Device, Tensor};
use candle_transformers::generation::LogitsProcessor;
use candle_transformers::models::bert::{BertModel, Config, DTYPE};
use candle_transformers::models::quantized_llama::ModelWeights as QuantizedLlama;
use std::collections::HashMap;
use std::io::Cursor;
use std::sync::{Arc, RwLock};
use tokenizers::Tokenizer;
use tracing::{info, warn};

/// Output from autoregressive text generation.
pub struct GenerateOutput {
    pub token_ids: Vec<u32>,
    pub text: String,
}

/// Inference engine powered by Candle for production use
#[derive(Clone)]
pub struct CandleInferenceEngine {
    device: Device,
    models: Arc<RwLock<HashMap<String, Arc<LoadedModel>>>>,
}

enum LoadedModel {
    Bert(LoadedBertModel),
    QuantizedLlama(LoadedQuantizedLlamaModel),
}

struct LoadedBertModel {
    model: BertModel,
    tokenizer: Tokenizer,
    device: Device,
}

struct LoadedQuantizedLlamaModel {
    model: QuantizedLlama,
    tokenizer: Tokenizer,
    device: Device,
}

impl CandleInferenceEngine {
    /// Create a new CandleInferenceEngine, detecting CUDA availability.
    ///
    /// When built with the `cuda` feature:
    /// - Uses `EPHEMERALML_GPU_ID` env var to select GPU device (default: 0)
    /// - Falls back to CPU if CUDA is compiled in but no GPU is available
    ///
    /// When built without `cuda`: always uses CPU.
    pub fn new() -> Result<Self> {
        let device = if cfg!(feature = "cuda") {
            let device_id: usize = std::env::var("EPHEMERALML_GPU_ID")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if candle_core::utils::cuda_is_available() {
                info!(
                    step = "device_init",
                    device = "cuda",
                    gpu_id = device_id,
                    "CUDA available — using GPU"
                );
                Device::new_cuda(device_id).map_err(|e| EnclaveError::CandleError(e.to_string()))?
            } else {
                warn!(
                    step = "device_init",
                    "CUDA feature enabled but no GPU available — falling back to CPU"
                );
                Device::Cpu
            }
        } else {
            info!(step = "device_init", device = "cpu", "Using CPU device");
            Device::Cpu
        };
        Ok(Self {
            device,
            models: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Load and register a BERT model from configuration, weights, and tokenizer data
    pub fn register_model(
        &self,
        model_id: &str,
        config_json: &[u8],
        weights_safetensors: &[u8],
        tokenizer_json: &[u8],
    ) -> Result<()> {
        let config: Config = serde_json::from_slice(config_json).map_err(|e| {
            EnclaveError::Enclave(EphemeralError::SerializationError(e.to_string()))
        })?;

        let (vb, _naming) = ephemeral_ml_common::inference::bert_var_builder_from_safetensors(
            weights_safetensors.to_vec(),
            DTYPE,
            &self.device,
        )
        .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let model =
            BertModel::load(vb, &config).map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let tokenizer = Tokenizer::from_bytes(tokenizer_json)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let loaded_model = Arc::new(LoadedModel::Bert(LoadedBertModel {
            model,
            tokenizer,
            device: self.device.clone(),
        }));
        let mut models = self.models.write().map_err(|_| {
            EnclaveError::Enclave(EphemeralError::Internal("Lock poisoned".to_string()))
        })?;
        models.insert(model_id.to_string(), loaded_model);
        Ok(())
    }

    /// Load and register a quantized GGUF model
    pub fn register_model_gguf(
        &self,
        model_id: &str,
        gguf_data: &[u8],
        tokenizer_json: &[u8],
    ) -> Result<()> {
        let mut reader = Cursor::new(gguf_data);
        let content = candle_core::quantized::gguf_file::Content::read(&mut reader)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let model = QuantizedLlama::from_gguf(content, &mut reader, &self.device)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let tokenizer = Tokenizer::from_bytes(tokenizer_json)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let loaded_model = Arc::new(LoadedModel::QuantizedLlama(LoadedQuantizedLlamaModel {
            model,
            tokenizer,
            device: self.device.clone(),
        }));

        let mut models = self.models.write().map_err(|_| {
            EnclaveError::Enclave(EphemeralError::Internal("Lock poisoned".to_string()))
        })?;
        models.insert(model_id.to_string(), loaded_model);
        Ok(())
    }

    /// Register an alias so that requests for `alias` resolve to the same
    /// loaded model as `target`.  No-op if `alias == target` or `target` is
    /// not registered.
    pub fn add_alias(&self, alias: &str, target: &str) -> Result<()> {
        if alias == target {
            return Ok(());
        }
        let models = self.models.read().map_err(|_| {
            EnclaveError::Enclave(EphemeralError::Internal("Lock poisoned".to_string()))
        })?;
        if let Some(m) = models.get(target) {
            let m = Arc::clone(m);
            drop(models);
            let mut models = self.models.write().map_err(|_| {
                EnclaveError::Enclave(EphemeralError::Internal("Lock poisoned".to_string()))
            })?;
            models.insert(alias.to_string(), m);
        }
        Ok(())
    }

    /// Execute inference by model ID (embeddings / raw logits)
    pub fn execute_by_id(&self, model_id: &str, input: &[u8]) -> Result<Vec<f32>> {
        let models = self.models.read().map_err(|_| {
            EnclaveError::Enclave(EphemeralError::Internal("Lock poisoned".to_string()))
        })?;
        let loaded = models.get(model_id).ok_or_else(|| {
            EnclaveError::Enclave(EphemeralError::InferenceError(format!(
                "Model {} not loaded in engine",
                model_id
            )))
        })?;

        match loaded.as_ref() {
            LoadedModel::Bert(loaded) => self.execute_bert(loaded, input),
            LoadedModel::QuantizedLlama(loaded) => self.execute_quantized_llama(loaded, input),
        }
    }

    /// Execute autoregressive text generation by model ID.
    ///
    /// Only supported for generative models (QuantizedLlama). Returns an error
    /// for embedding models (BERT).
    pub fn execute_by_id_generate(
        &self,
        model_id: &str,
        input: &[u8],
        max_tokens: usize,
        temperature: f64,
        top_p: f64,
    ) -> Result<GenerateOutput> {
        let models = self.models.read().map_err(|_| {
            EnclaveError::Enclave(EphemeralError::Internal("Lock poisoned".to_string()))
        })?;
        let loaded = models.get(model_id).ok_or_else(|| {
            EnclaveError::Enclave(EphemeralError::InferenceError(format!(
                "Model {} not loaded in engine",
                model_id
            )))
        })?;

        match loaded.as_ref() {
            LoadedModel::Bert(_) => Err(EnclaveError::Enclave(EphemeralError::InferenceError(
                "Text generation is not supported for BERT models (use execute_by_id for embeddings)".to_string(),
            ))),
            LoadedModel::QuantizedLlama(loaded) => {
                self.execute_quantized_llama_generate(loaded, input, max_tokens, temperature, top_p)
            }
        }
    }

    fn execute_bert(&self, loaded: &LoadedBertModel, input: &[u8]) -> Result<Vec<f32>> {
        let text = std::str::from_utf8(input).map_err(|e| {
            EnclaveError::Enclave(EphemeralError::InvalidInput(format!(
                "Invalid UTF-8 input: {}",
                e
            )))
        })?;

        let tokens = loaded
            .tokenizer
            .encode(text, true)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let token_ids = tokens.get_ids();
        let attention_mask = tokens.get_attention_mask();

        let input_ids = Tensor::new(token_ids, &loaded.device)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?
            .unsqueeze(0)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let token_type_ids = Tensor::new(tokens.get_type_ids(), &loaded.device)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?
            .unsqueeze(0)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        // The tokenizer may pad the text to a fixed length (the MiniLM tokenizer
        // pads to 128 tokens). The model must be told which tokens are real:
        // without the mask it reads the padding as part of the text and every
        // token's output changes.
        let mask = Tensor::new(attention_mask, &loaded.device)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;
        let model_mask = mask
            .unsqueeze(0)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let embeddings = loaded
            .model
            .forward(&input_ids, &token_type_ids, Some(&model_mask))
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?
            .squeeze(0)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        // Mask-aware mean pooling
        let mask = mask
            .to_dtype(embeddings.dtype())
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let mask_expanded = mask
            .unsqueeze(1)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?
            .broadcast_as(embeddings.shape())
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let masked_embeddings = embeddings
            .mul(&mask_expanded)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let sum_embeddings = masked_embeddings
            .sum(0)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let sum_mask = mask
            .sum(0)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?
            .to_dtype(embeddings.dtype())
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let mean_embeddings = sum_embeddings
            .broadcast_div(&sum_mask)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let res = mean_embeddings
            .to_vec1::<f32>()
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        Ok(res)
    }

    fn execute_quantized_llama(
        &self,
        loaded: &LoadedQuantizedLlamaModel,
        input: &[u8],
    ) -> Result<Vec<f32>> {
        let text = std::str::from_utf8(input).map_err(|e| {
            EnclaveError::Enclave(EphemeralError::InvalidInput(format!(
                "Invalid UTF-8 input: {}",
                e
            )))
        })?;

        let tokens = loaded
            .tokenizer
            .encode(text, true)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let token_ids = tokens.get_ids();
        let input_ids = Tensor::new(token_ids, &loaded.device)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?
            .unsqueeze(0)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let mut model = loaded.model.clone();
        let logits = model
            .forward(&input_ids, 0)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        // Quantized models return logits for the last token only: [1, vocab_size].
        // Squeeze batch dim to get [vocab_size].
        let last_logits = logits
            .squeeze(0)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let res = last_logits
            .to_vec1::<f32>()
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        Ok(res)
    }

    /// Autoregressive text generation for quantized Llama models.
    ///
    /// 1. Tokenizes input text
    /// 2. Runs prompt tokens through the model (prefill)
    /// 3. Samples next token using LogitsProcessor (temperature + top-p)
    /// 4. Loops until EOS or max_tokens
    /// 5. Decodes generated tokens back to text
    fn execute_quantized_llama_generate(
        &self,
        loaded: &LoadedQuantizedLlamaModel,
        input: &[u8],
        max_tokens: usize,
        temperature: f64,
        top_p: f64,
    ) -> Result<GenerateOutput> {
        let text = std::str::from_utf8(input).map_err(|e| {
            EnclaveError::Enclave(EphemeralError::InvalidInput(format!(
                "Invalid UTF-8 input: {}",
                e
            )))
        })?;

        let tokens = loaded
            .tokenizer
            .encode(text, true)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let prompt_ids = tokens.get_ids().to_vec();
        let prompt_len = prompt_ids.len();

        // Initialize LogitsProcessor with a random seed for non-deterministic sampling
        let seed = rand::random::<u64>();
        let mut logits_processor = LogitsProcessor::new(seed, Some(temperature), Some(top_p));

        let mut model = loaded.model.clone();

        // Prefill: forward pass on all prompt tokens at once
        let input_ids = Tensor::new(prompt_ids.as_slice(), &loaded.device)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?
            .unsqueeze(0)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let logits = model
            .forward(&input_ids, 0)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        // Quantized models return logits for the last token only: [1, vocab_size].
        // Squeeze batch dim to get [vocab_size] for sampling.
        let last_logits = logits
            .squeeze(0)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        // Sample first generated token
        let first_token = logits_processor
            .sample(&last_logits)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        let mut generated_tokens: Vec<u32> = vec![first_token];

        // Llama 3 EOS tokens
        const EOS_TOKEN: u32 = 128001; // <|end_of_text|>
        const EOT_TOKEN: u32 = 128009; // <|eot_id|>

        if first_token == EOS_TOKEN || first_token == EOT_TOKEN {
            // Model immediately signaled end
        } else {
            // Autoregressive generation loop
            for i in 0..max_tokens.saturating_sub(1) {
                let pos = prompt_len + i + 1;
                let next_input = Tensor::new(&[*generated_tokens.last().unwrap()], &loaded.device)
                    .map_err(|e| EnclaveError::CandleError(e.to_string()))?
                    .unsqueeze(0)
                    .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

                let logits = model
                    .forward(&next_input, pos)
                    .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

                let logits = logits
                    .squeeze(0)
                    .map_err(|e| EnclaveError::CandleError(e.to_string()))?
                    .squeeze(0)
                    .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

                let next_token = logits_processor
                    .sample(&logits)
                    .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

                if next_token == EOS_TOKEN || next_token == EOT_TOKEN {
                    break;
                }

                generated_tokens.push(next_token);
            }
        }

        // Decode generated tokens to text
        let decoded_text = loaded
            .tokenizer
            .decode(&generated_tokens, true)
            .map_err(|e| EnclaveError::CandleError(e.to_string()))?;

        info!(
            step = "generate",
            prompt_tokens = prompt_len,
            generated_tokens = generated_tokens.len(),
            "Text generation complete"
        );

        Ok(GenerateOutput {
            token_ids: generated_tokens,
            text: decoded_text,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build an engine and insert a sentinel Arc under `id`.
    /// We never call inference — only test map-level alias routing.
    fn engine_with_sentinel(id: &str) -> (CandleInferenceEngine, Arc<LoadedModel>) {
        let engine = CandleInferenceEngine {
            device: Device::Cpu,
            models: Arc::new(RwLock::new(HashMap::new())),
        };
        // Minimal BPE tokenizer (empty vocab).
        let tokenizer = Tokenizer::from_bytes(
            br#"{"version":"1.0","truncation":null,"padding":null,"added_tokens":[],"normalizer":null,"pre_tokenizer":null,"post_processor":null,"decoder":null,"model":{"type":"BPE","dropout":null,"unk_token":null,"continuing_subword_prefix":null,"end_of_word_suffix":null,"fuse_unk":false,"byte_fallback":false,"vocab":{},"merges":[]}}"#
        ).expect("minimal tokenizer");
        // Construct a real BertModel from a minimal config + empty safetensors.
        let config = Config {
            vocab_size: 2,
            hidden_size: 4,
            num_hidden_layers: 1,
            num_attention_heads: 1,
            intermediate_size: 4,
            ..Default::default()
        };
        let vb = candle_nn::VarBuilder::zeros(DTYPE, &Device::Cpu);
        let model = BertModel::load(vb, &config).expect("build minimal BertModel");
        let sentinel = Arc::new(LoadedModel::Bert(LoadedBertModel {
            model,
            tokenizer,
            device: Device::Cpu,
        }));
        engine
            .models
            .write()
            .unwrap()
            .insert(id.to_string(), Arc::clone(&sentinel));
        (engine, sentinel)
    }

    #[test]
    fn add_alias_makes_model_accessible_by_alias() {
        let (engine, sentinel) = engine_with_sentinel("minilm-l6-v2");

        // Before alias: "stage-0" not in map
        assert!(!engine.models.read().unwrap().contains_key("stage-0"));

        engine.add_alias("stage-0", "minilm-l6-v2").unwrap();

        let models = engine.models.read().unwrap();
        assert!(models.contains_key("stage-0"));
        assert!(models.contains_key("minilm-l6-v2"));
        assert!(Arc::ptr_eq(models.get("stage-0").unwrap(), &sentinel));
    }

    #[test]
    fn add_alias_noop_when_same() {
        let (engine, _) = engine_with_sentinel("model-a");
        engine.add_alias("model-a", "model-a").unwrap();
        assert_eq!(engine.models.read().unwrap().len(), 1);
    }

    #[test]
    fn add_alias_noop_when_target_missing() {
        let (engine, _) = engine_with_sentinel("model-a");
        engine.add_alias("alias", "nonexistent").unwrap();
        assert!(!engine.models.read().unwrap().contains_key("alias"));
    }
}
