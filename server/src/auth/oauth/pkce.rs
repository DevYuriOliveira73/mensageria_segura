use getrandom;
use sha2::{Digest, Sha256};
use base64::{Engine, prelude::BASE64_URL_SAFE, prelude::BASE64_URL_SAFE_NO_PAD};
use crate::error::AppError;

pub struct Pkce {
    pub verifier: String,
    pub challenge: String
}

impl Pkce {
    pub fn generate() -> Result<Pkce, AppError> {
        let mut buffer: [u8; 32] = [0u8; 32];
        getrandom::fill(&mut buffer)
            .map_err(|error| AppError::Random(error.to_string()))?;

        let verifier: String = BASE64_URL_SAFE.encode(&buffer); // Esse é o nosso verifier

        let hash = Sha256::digest(&verifier);
        let challenge: String = BASE64_URL_SAFE_NO_PAD.encode(hash); // Esse é o nosso challenger -> C = BASE64URL(SHA256(V))

        Ok(Self { verifier, challenge })
    }
}