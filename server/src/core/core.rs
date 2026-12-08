use std::sync::Arc;
use std::{fs::File, path::Path};
use std::io::BufReader;
use std::collections::HashMap;

use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use rustls_pemfile::{certs, private_key};
use sha2::Digest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock, mpsc, oneshot};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::auth::oauth::manager::OAuthManager;
use crate::auth::oauth::structures::{AuthenticatedUser, OAuthEvent};
use crate::core::dispatcher::{Dispatcher};
use crate::core::global_reader::{GlobalReader, ReaderEvent};
use crate::core::session::{ClientRegistry};
use crate::error::AppError;
use crate::logger::Logger;


fn load_cert(path: &Path) -> Result<Vec<CertificateDer<'static>>, AppError> {
    let file: File = File::open(path)?;
    let mut reader: BufReader<File> = BufReader::new(file);

    Ok(certs(&mut reader).collect::<Result<Vec<_>, _>>()?)
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, AppError> {
    let file: File = File::open(path)?;
    let mut reader: BufReader<File> = BufReader::new(file);

    private_key(&mut reader)?
    .ok_or(AppError::MissingValue("Chave privada"))
}


pub struct Server {
    sessions: Arc<RwLock<ClientRegistry>>,
    global_reader: GlobalReader,
    dispatcher: Option<Dispatcher>,
    oauth_manager: Arc<OAuthManager>,
    oauth_receiver: Option<mpsc::Receiver<OAuthEvent>>,
    pending_auth: Arc<Mutex<HashMap<String, oneshot::Sender<Result<AuthenticatedUser, ()>>>>>,
}

impl Server {
    pub fn new(oauth_manager: Arc<OAuthManager>, oauth_receiver: tokio::sync::mpsc::Receiver<OAuthEvent>) -> Self {
        let (sender, receiver) = tokio::sync::mpsc::channel::<ReaderEvent>(100);

        let sessions: Arc<RwLock<ClientRegistry>> = Arc::new(RwLock::new(ClientRegistry::new()));
        let global_reader: GlobalReader = GlobalReader::new(sender);
        let dispatcher: Dispatcher = Dispatcher::new(receiver, sessions.clone());


        Self { 
            sessions,
            global_reader,
            dispatcher: Some(dispatcher),
            oauth_manager,
            oauth_receiver: Some(oauth_receiver),
            pending_auth: Arc::new(Mutex::new(HashMap::new())),
        }
    }


    fn config(&self, cert: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> Result<ServerConfig, AppError> {
        let server_conf: ServerConfig = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert, key)?;

        Ok(server_conf)
    }

    pub async fn run(&mut self) -> Result<(), AppError> {
        let crypto_provider: tokio_rustls::rustls::crypto::CryptoProvider =
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider();

        match crypto_provider.install_default() {
            Ok(()) => Logger::info("Provedor criptografico Rustls AWS-LC instalado"),
            Err(_) => Logger::info("Provedor criptografico Rustls ja estava instalado"),
        }

        Logger::info("Carregando certificado: mensageriat3.cer");
        let cert: Vec<CertificateDer<'static>> = load_cert(Path::new("mensageriat3.cer"))?;
        Logger::info("Certificado carregado");

        Logger::info("Carregando chave privada: mensageriat3_skey.key");
        let key: PrivateKeyDer<'static> = load_key(Path::new("mensageriat3_skey.key"))?;
        Logger::info("Chave privada carregada");

        let config: ServerConfig = self.config(cert, key)?;
        Logger::info("Configuracao TLS criada");

        let acceptor: TlsAcceptor = TlsAcceptor::from(Arc::new(config));
        let listener: TcpListener = TcpListener::bind("0.0.0.0:9000").await?;
        Logger::info("Servidor TLS ouvindo em 0.0.0.0:9000");

        if let Some(mut dispatcher) = self.dispatcher.take() {
            tokio::spawn(async move {
                Logger::info("Dispatcher iniciado");
                dispatcher.run().await;
                Logger::info("Dispatcher encerrado");
            });
        }

        let oauth_receiver = self.oauth_receiver.take()
            .ok_or(AppError::MissingValue("Canal de autenticacao OAuth"))?;
        let pending_auth = self.pending_auth.clone();
        tokio::spawn(async move {
            Self::route_authenticated_users(oauth_receiver, pending_auth).await;
        });

        self.handle_connections(acceptor, listener).await?;

        Ok(())
    }

    fn generate_connection_id() -> Result<String, AppError> {
        let mut buffer: [u8; 32] = [0u8; 32];
        getrandom::fill(&mut buffer)
            .map_err(|error| AppError::Random(error.to_string()))?;

        let id: String = BASE64_URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(&buffer));

        Ok(id)

    }

    async fn handle_connections(&self, acceptor: TlsAcceptor, listener: TcpListener) -> Result<(), AppError> {
        loop {
            let (stream, addr) = match listener.accept().await {
                Ok(connection) => connection,
                Err(error) => {
                    Logger::error(format_args!("Erro ao aceitar conexao TCP: {error}"));
                    return Err(AppError::Io(error));
                }
            };
            Logger::info(format_args!("Nova conexao TCP recebida de {addr}"));

            let acceptor = acceptor.clone();
            let sessions = self.sessions.clone();
            let global_reader = self.global_reader.clone();
            let oauth_manager = self.oauth_manager.clone();
            let pending_auth = self.pending_auth.clone();
            tokio::spawn(async move {
                if let Err(error) = Self::handle_connection(
                    stream,
                    addr,
                    acceptor,
                    sessions,
                    global_reader,
                    oauth_manager,
                    pending_auth,
                ).await {
                    Logger::error(format_args!("Falha ao processar conexao de {addr}: {error}"));
                }
            });
        }
    }

    async fn route_authenticated_users(
        mut oauth_receiver: mpsc::Receiver<OAuthEvent>,
        pending_auth: Arc<Mutex<HashMap<String, oneshot::Sender<Result<AuthenticatedUser, ()>>>>>,
    ) {
        while let Some(event) = oauth_receiver.recv().await {
            let (state, result) = match event {
                OAuthEvent::Authenticated { state, user } => (state, Ok(user)),
                OAuthEvent::Rejected { state } => (state, Err(())),
            };
            let sender = pending_auth.lock().await.remove(&state);

            match sender {
                Some(sender) => {
                    if sender.send(result).is_err() {
                        Logger::warn(format_args!("Conexao com estado OAuth {state} fechou antes do callback"));
                    }
                }
                None => Logger::warn(format_args!("Callback OAuth sem conexao pendente para estado {state}")),
            }
        }

        Logger::error("Canal de autenticacao OAuth encerrado");
    }

    async fn handle_connection(
        stream: TcpStream,
        addr: std::net::SocketAddr,
        acceptor: TlsAcceptor,
        sessions: Arc<RwLock<ClientRegistry>>,
        global_reader: GlobalReader,
        oauth_manager: Arc<OAuthManager>,
        pending_auth: Arc<Mutex<HashMap<String, oneshot::Sender<Result<AuthenticatedUser, ()>>>>>,
    ) -> Result<(), AppError> {
        let tls_stream = match acceptor.accept(stream).await {
            Ok(tls_stream) => tls_stream,
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                Logger::warn(format_args!("Conexao de {addr} encerrada antes de completar o handshake TLS"));
                return Ok(());
            }
            Err(error) => {
                Logger::error(format_args!("Erro no handshake TLS com {addr}: {error}"));
                return Ok(());
            }
        };

        Logger::info(format_args!("Conexao TLS estabelecida com {addr}"));
        let (mut reader, mut writer) = tokio::io::split(tls_stream);
        let connection_id: String = Self::generate_connection_id()?;
        Logger::info(format_args!("Conexao identificada como {connection_id}"));

        let (url, state): (String, String) = match oauth_manager.begin_authentication(connection_id.clone()).await {
            Ok(authentication) => authentication,
            Err(error) => return Err(error),
        };
        let (auth_sender, auth_receiver) = oneshot::channel();
        pending_auth.lock().await.insert(state.clone(), auth_sender);

        let url_line: String = format!("{url}\n");
        if let Err(error) = writer.write_all(url_line.as_bytes()).await {
            pending_auth.lock().await.remove(&state);
            return Err(AppError::Io(error));
        }
        Logger::info(format_args!("URL OAuth enviada para {addr}"));

        let user: AuthenticatedUser = match auth_receiver.await {
            Ok(Ok(user)) => user,
            Ok(Err(())) => {
                Logger::info(format_args!("Login OAuth recusado para {addr}"));
                return Ok(());
            }
            Err(_) => {
                pending_auth.lock().await.remove(&state);
                return Err(AppError::ChannelClosed);
            }
        };

        Logger::info(format_args!("Login OAuth concluido para {addr}"));
        Logger::info("Dados do usuario conectado:");
        Logger::info(format_args!("  ID da conexao: {}", user.connection_id));
        Logger::info(format_args!("  Google subject: {}", user.subject));
        Logger::info(format_args!("  Email: {}", user.email));
        Logger::info(format_args!("  Email verificado: {}", user.email_verified));
        Logger::info(format_args!("  Nome: {}", user.name.as_deref().unwrap_or("(nao informado)")));

        Dispatcher::send_connection_success(&mut writer, &user).await?;
        Logger::info(format_args!("Mensagem connection_success enviada para {addr}"));

        let mut keybuf: [u8; 32] = [0u8; 32];
        reader.read_exact(&mut keybuf).await?;
        let public_key: Vec<u8> = keybuf.to_vec();

        let mut registry = sessions.write().await;
        registry.register(user, public_key.clone(), writer).await;
        drop(registry);

        Dispatcher::broadcast_new_user(&sessions, &connection_id, &public_key).await;
        Logger::info(format_args!("Notificacao new_user enviada: {connection_id}"));

        global_reader.register(reader, connection_id);
        Ok(())
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oauth_rejection_completes_pending_handshake() {
        let (event_sender, event_receiver) = mpsc::channel(1);
        let (pending_sender, pending_receiver) = oneshot::channel();
        let pending_auth = Arc::new(Mutex::new(HashMap::from([(
            "oauth-state".to_string(),
            pending_sender,
        )])));
        let router = tokio::spawn(Server::route_authenticated_users(event_receiver, pending_auth));

        assert!(event_sender.send(OAuthEvent::Rejected {
            state: "oauth-state".to_string(),
        }).await.is_ok());
        assert!(matches!(pending_receiver.await, Ok(Err(()))));

        router.abort();
        assert!(router.await.is_err());
    }
}