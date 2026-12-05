/*
    Web server axum para receber o code access do usuário
*/

use std::sync::Arc;
use axum::{Router, routing::get};
use tokio::net::TcpListener;

use crate::{auth::oauth::{manager::OAuthManager, structures::AuthenticatedUser}, webserver::routes::callback};
use crate::error::AppError;
use crate::logger::Logger;

pub struct WebServer {
    host: &'static str,
    port: u16,
    state: WebState
}

#[derive(Clone)]
pub struct WebState {
    pub oauth_manager: Arc<OAuthManager>,
    pub oauth_sender: tokio::sync::mpsc::Sender<AuthenticatedUser>
}

impl WebServer {
    pub fn new(oauth_manager: Arc<OAuthManager>, oauth_sender: tokio::sync::mpsc::Sender<AuthenticatedUser>) -> Self {
        let state: WebState = WebState { oauth_manager, oauth_sender };
        Self { host: "0.0.0.0", port: 8000, state }
    }

    async fn create_router(&self) -> Router {
        let router: Router = Router::new()
        .route("/callback", get(callback))
        .with_state(self.state.clone()); 

        router
    }

    pub async fn setup_and_run(&self) -> Result<(), AppError> {
        let router: Router = self.create_router().await;

        let listener: TcpListener = TcpListener::bind(format!("{}:{}", &self.host, self.port)).await?;
        Logger::info(format_args!("Servidor OAuth HTTP ouvindo em {}:{}", &self.host, self.port));

        axum::serve(listener, router).await?;

        Ok(())
    }
}