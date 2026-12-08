use std::{collections::HashMap};

use crate::auth::oauth::{store::OAuthStore, structures::AuthenticatedUser, transaction::OAuthTransaction};
use crate::error::AppError;

use dotenvy::vars;
use openidconnect::{
    TokenResponse,
    AuthorizationCode, 
    ClientId, 
    ClientSecret, 
    CsrfToken, 
    IssuerUrl, 
    Nonce, 
    PkceCodeChallenge, 
    PkceCodeVerifier, 
    RedirectUrl, 
    Scope, 
    EndpointMaybeSet,
    EndpointNotSet,
    EndpointSet,
    core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata},
    reqwest
};


/*

Estrutura da URL do primeiro redirect Oauth:

https://accounts.google.com/o/oauth2/v2/auth
    ?client_id=SEU_CLIENT_ID
    &redirect_uri=http://localhost:8000/callback
    &response_type=code
    &scope=openid%20email%20profile
    &state=STATE
    &nonce=NONCE
    &code_challenge=CHALLENGE
    &code_challenge_method=S256
    &access_type=offline


Estrutura da obtenção de token

https://oauth2.googleapis.com/token

code=CODE
&client_id=CLIENT ID
&client_secret=SECRET 
&redirect_uri=REDIRECT
&grant_type=authorization_code
&code_verifier=VERIFIER
*/


type GoogleProviderMetadata = openidconnect::ProviderMetadata<openidconnect::EmptyAdditionalProviderMetadata, openidconnect::core::CoreAuthDisplay, openidconnect::core::CoreClientAuthMethod, openidconnect::core::CoreClaimName, openidconnect::core::CoreClaimType, openidconnect::core::CoreGrantType, openidconnect::core::CoreJweContentEncryptionAlgorithm, openidconnect::core::CoreJweKeyManagementAlgorithm, openidconnect::core::CoreJsonWebKey, openidconnect::core::CoreResponseMode, openidconnect::core::CoreResponseType, openidconnect::core::CoreSubjectIdentifierType>;


type GoogleClient = CoreClient<
    EndpointSet,       // Authorization URL
    EndpointNotSet,    // Device Authorization URL
    EndpointNotSet,    // Introspection URL
    EndpointNotSet,    // Revocation URL
    EndpointMaybeSet,  // Token URL
    EndpointMaybeSet,  // UserInfo URL
>;


pub struct OAuthManager {
    store: OAuthStore,
    client: GoogleClient,
    http_client: reqwest::Client
}

async fn provider_metadata(issuer_url: IssuerUrl) -> Result<(GoogleProviderMetadata, reqwest::Client), AppError> {
    let http_client: reqwest::Client = reqwest::ClientBuilder::new()
        .redirect(reqwest::redirect::Policy::none()).build()?;

    let provider_metadata: GoogleProviderMetadata = CoreProviderMetadata::discover_async(issuer_url, &http_client)
        .await
        .map_err(|error| AppError::OAuth(error.to_string()))?;

    Ok((provider_metadata, http_client))
}


impl OAuthManager {
    pub async fn new() -> Result<Self, AppError> {
        dotenvy::dotenv()?;

        let mut vars: HashMap<String, String> = vars().collect();

        let client_id: String = vars.remove("CLIENT_ID")
            .ok_or_else(|| AppError::MissingValue("CLIENT_ID"))?;
        let client_secret: String = vars.remove("CLIENT_SECRET")
            .ok_or_else(|| AppError::MissingValue("CLIENT_SECRET"))?;
        let redirect_uri: String = String::from("http://localhost:8000/callback");

        let issuer: IssuerUrl = IssuerUrl::new("https://accounts.google.com".to_string())
            .map_err(|error| AppError::Config(error.to_string()))?;
        let client_id: ClientId = ClientId::new(client_id);
        let client_secret: ClientSecret = ClientSecret::new(client_secret);

        let (provider_metadata, http_client) = provider_metadata(issuer).await?;

        let client: GoogleClient = CoreClient::from_provider_metadata(provider_metadata, client_id, Some(client_secret))
        .set_redirect_uri(RedirectUrl::new(redirect_uri)
            .map_err(|error| AppError::Config(error.to_string()))?);

        Ok(
            Self { 
                store: OAuthStore::new(), 
                client: client,
                http_client
            }
        )
    }

    pub async fn begin_authentication(&self, connection_id: String) -> Result<(String, String), AppError> {
        let transaction: OAuthTransaction = OAuthTransaction::generate(connection_id)?;

        let verifier: PkceCodeVerifier = PkceCodeVerifier::new(
            transaction.pkce.verifier.clone()
        );

        let challenge: PkceCodeChallenge = PkceCodeChallenge::from_code_verifier_sha256(&verifier);

        let state: String = transaction.state.clone();
        let nonce: String = transaction.nonce.clone();
        let state_for_oauth = state.clone();


        let (auth_url, _, _) = self.client.authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            move || CsrfToken::new(state_for_oauth),
            move || Nonce::new(nonce)
        )
        .add_scope(Scope::new("openid".to_string()))
        .add_scope(Scope::new("email".to_string()))
        .add_scope(Scope::new("profile".to_string()))
        .set_pkce_challenge(challenge)
        .add_extra_param("access_type", "offline")
        .url();

        self.store.insert(transaction).await;

        Ok((auth_url.to_string(), state))

        
    }

    pub async fn complete_authentication(&self, code: &str, state: &str) -> Result<AuthenticatedUser, AppError> {
        let stored_state: OAuthTransaction = self.store.consume(state).await
            .ok_or_else(|| AppError::OAuth("Estado OAuth invalido ou expirado".to_string()))?;

        let token_response = self.client.exchange_code(
            AuthorizationCode::new(code.to_string())
        )
        .map_err(|error| AppError::OAuth(error.to_string()))?
        .set_pkce_verifier(PkceCodeVerifier::new(stored_state.pkce.verifier.clone()))
        .request_async(&self.http_client)
        .await
        .map_err(|error| AppError::OAuth(error.to_string()))?;

        let id_token = token_response.id_token()
            .ok_or_else(|| AppError::OAuth("Google nao retornou um ID Token".to_string()))?;

        let nonce: Nonce = Nonce::new(stored_state.nonce.clone());

        let claims = id_token.claims(
            &self.client.id_token_verifier(), 
            &nonce
        )
        .map_err(|error| AppError::OAuth(error.to_string()))?;

        let email = claims.email()
            .map(|email| email.to_string())
            .ok_or_else(|| AppError::OAuth("Google nao retornou um email".to_string()))?;
        let email_verified = claims.email_verified().unwrap_or(false);
        if !email_verified {
            return Err(AppError::OAuth("Email Google nao verificado".to_string()));
        }

        let user: AuthenticatedUser = AuthenticatedUser {
            connection_id: stored_state.connection_id,
            subject: claims.subject().as_str().to_string(),
            email,
            email_verified,
            name: claims.name().and_then(|name| name.get(None)).map(|name| name.to_string()),
            id_token: id_token.to_string(),
        };

        Ok(user)
    }

    pub async fn reject_authentication(&self, state: &str) {
        self.store.consume(state).await;
    }
}
