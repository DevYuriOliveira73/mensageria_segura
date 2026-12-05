use axum::{extract::{Query, Request, State}, response::IntoResponse};
use tower_http::services::ServeFile;
use tower::util::ServiceExt;

use crate::{webserver::{structures::OAuthCallback, webserver::WebState}};
use crate::logger::Logger;

pub async fn callback(State(webstate): State<WebState>, Query(params): Query<OAuthCallback>, req: Request) -> impl IntoResponse {
    let mut html_file: &str = "static/success.html";
    
    if let Some(_error) = params.error {
        Logger::warn(format_args!("Autenticacao OAuth recusada: {_error}"));
        html_file = "static/error.html";
    } else {
        let Some(code) = params.code else {
            Logger::warn("Callback OAuth invalido: code ausente");
            html_file = "static/error.html";
            return ServeFile::new(html_file).oneshot(req).await;
        };
        let state: String = params.state;

        match webstate.oauth_manager.complete_authentication(&code, &state).await {
            Ok(user) => {
                if let Err(err) = webstate.oauth_sender.send(user).await {
                    Logger::error(format_args!("Erro ao enviar usuario autenticado: {err}"));
                    html_file = "static/error.html";
                }
            }
            Err(err) => {
                Logger::error(format_args!("Erro na autenticacao: {err}"));
                html_file = "static/error.html";
            }
        }

    }

    ServeFile::new(html_file).oneshot(req).await

}