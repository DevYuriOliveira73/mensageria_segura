use crate::core::core::Server;

use crate::auth::oauth::structures::AuthenticatedUser;
use crate::auth::oauth::manager::OAuthManager;
use crate::webserver::webserver::WebServer;
use crate::error::AppError;
use crate::logger::Logger;

use std::sync::Arc;

pub mod core;
pub mod webserver;
pub mod auth;
pub mod error;
pub mod logger;


#[tokio::main]
async fn main() -> Result<(), AppError>{
    Logger::info("Iniciando aplicacao...");

    Logger::info("Inicializando OAuth e carregando metadados do Google...");
    let manager: Arc<OAuthManager> = match OAuthManager::new().await {
        Ok(manager) => Arc::new(manager),
        Err(error) => {
            Logger::error(format_args!("Erro ao inicializar OAuth; servidores nao foram iniciados: {error}"));
            return Err(error);
        }
    };
    let (auth_sd, auth_rcv) = tokio::sync::mpsc::channel::<AuthenticatedUser>(100);

    let webserver: WebServer = WebServer::new(manager.clone(), auth_sd);
    let mut server: Server = Server::new(manager.clone(), auth_rcv);

    Logger::info("Iniciando servidor OAuth na porta 8000...");
    tokio::spawn(async move {
        if let Err(error) = webserver.setup_and_run().await {
            Logger::error(format_args!("Erro no servidor OAuth: {error}"));
        }
    });

    Logger::info("Iniciando servidor de mensageria...");
    if let Err(error) = server.run().await {
        Logger::error(format_args!("Erro fatal no servidor de mensageria: {error}"));
        return Err(error);
    }

    Ok(())
}
