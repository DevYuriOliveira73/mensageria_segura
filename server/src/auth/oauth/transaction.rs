use crate::auth::oauth::pkce::Pkce;

use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use crate::error::AppError;

pub struct OAuthTransaction {
    pub state: String,
    pub nonce: String,
    pub pkce: Pkce,
    pub created_at: std::time::Instant,

    pub connection_id: String // Identificador da conexão TCP
}

impl OAuthTransaction {
    pub fn gen_b64_token() -> Result<String, AppError> {
        let mut buffer: [u8; 32] = [0u8; 32];
        getrandom::fill(&mut buffer)
            .map_err(|error| AppError::Random(error.to_string()))?;

        Ok(BASE64_URL_SAFE_NO_PAD.encode(&buffer))
    }

    pub fn generate(connection_id: String) -> Result<Self, AppError> {
        let state: String = Self::gen_b64_token()?;
        let nonce: String = Self::gen_b64_token()?;
        let pkce: Pkce = Pkce::generate()?;

        Ok(Self { 
            state, nonce, pkce, connection_id,
            created_at: std::time::Instant::now()
        })
    }
}