use std::collections::HashMap;

use tokio::{io::WriteHalf, net::TcpStream};
use tokio_rustls::server::TlsStream;

use crate::auth::oauth::structures::AuthenticatedUser;


// Dicionario que armazena informações dos clientes conectados
pub struct ClientRegistry {
    pub clients: HashMap<String, Session>
}

// O core vai guardar o id associado ao session
// Como nessa nova versão a comunicação Cliente -> Servidor é protegida por TLS,
// os dados aqui vão apenas para o cliente que se conectar
pub struct Session { // Somente usuarios autenticados
    pub writer: WriteHalf<TlsStream<TcpStream>>,
    pub public_key: Vec<u8>,
    pub google_sub: String,
    pub email: Option<String>,
    pub seq_recv: i64, // inicia em -1
    pub seq_send: i64, // Inicia em 0
}


impl ClientRegistry {
    pub fn new() -> Self {
        Self { clients: HashMap::new() }
    }

    pub async fn register(&mut self, oauth_user: AuthenticatedUser, public_key: Vec<u8>, writer: WriteHalf<TlsStream<TcpStream>>) -> () {
        let session = Session {
            writer,
            public_key,
            google_sub: oauth_user.subject,
            email: oauth_user.email,
            seq_recv: -1,
            seq_send: 0
        };

        self.clients.insert(oauth_user.connection_id, session);
    }
}