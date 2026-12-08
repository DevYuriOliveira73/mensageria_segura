use serde::{Deserialize, Serialize};
use tokio::{io::{AsyncWrite, AsyncWriteExt}, sync::mpsc::Receiver};
use std::sync::Arc;
use tokio::sync::RwLock;
use base64::{Engine, prelude::BASE64_STANDARD};

use crate::core::session::ClientRegistry;
use crate::core::global_reader::ReaderEvent;
use crate::core::sequence::aceitar_seq_no;
use crate::error::AppError;
use crate::logger::Logger;
use crate::auth::oauth::structures::AuthenticatedUser;

pub struct Dispatcher {
    receiver: Receiver<ReaderEvent>,
    sessions: Arc<RwLock<ClientRegistry>>
}

impl Dispatcher {
    pub fn new(receiver: Receiver<ReaderEvent>, sessions: Arc<RwLock<ClientRegistry>>) -> Self {
        Self { receiver, sessions }
    }

    async fn parse_data(&self, data: &Vec<u8>) -> Result<Data, AppError> {
        /*
        O servidor espera receber tcp_frame_len (4B) + JSON puro
        O GlobalReader faz essa leitura e então redireciona apenas os bytes do JSON
        pelo canal.
         */

        let data: Data = serde_json::from_slice(data)?;

        Ok(data)
    }

    pub async fn send_connection_success(
        writer: &mut (impl AsyncWrite + Unpin),
        user: &AuthenticatedUser,
    ) -> Result<(), AppError> {
        let control_content: ControlContent = ControlContent {
            info: "connection_success".to_string(),
            data: vec![user.connection_id.clone()],
            auth: Some(AuthData {
                id_token: user.id_token.clone(),
                email: user.email.clone(),
                google_sub: user.subject.clone(),
            }),
        };
        let ciphertext: String = serde_json::to_string(&control_content)?;

        let message: Data = Data {
            sender_id: "servidor".to_string(),
            recipient_id: user.connection_id.clone(),
            seq_no: 0,
            nonce: String::new(),
            ciphertext,
            control: Some(true),
        };
        let frame: Vec<u8> = message.to_frame()?;
        writer.write_all(&frame).await?;

        Ok(())
    }

    pub async fn broadcast_new_user(
        sessions: &Arc<RwLock<ClientRegistry>>,
        client_id: &str,
        public_key: &[u8],
    ) -> () {
        let mut sessions = sessions.write().await;
        if !sessions.clients.contains_key(client_id) {
            Logger::error(format_args!(
                "Cliente recem-conectado nao encontrado no registro: {client_id}"
            ));
            return;
        }

        let existing_users: Vec<(String, Vec<u8>)> = sessions
            .clients
            .iter()
            .filter(|(recipient_id, _)| recipient_id.as_str() != client_id)
            .map(|(recipient_id, session)| (recipient_id.clone(), session.public_key.clone()))
            .collect();

        for (existing_id, existing_public_key) in existing_users {
            let frame = match Self::new_user_frame(client_id, &existing_id, &existing_public_key) {
                Ok(frame) => frame,
                Err(error) => {
                    Logger::error(format_args!(
                        "Erro ao montar notificacao de usuario existente: {error}"
                    ));
                    continue;
                }
            };
            if let Some(session) = sessions.clients.get_mut(client_id) {
                if let Err(error) = session.writer.write_all(&frame).await {
                    Logger::error(format_args!(
                        "Erro ao notificar novo cliente sobre usuario existente: {error}"
                    ));
                }
            }

            let frame = match Self::new_user_frame(&existing_id, client_id, public_key) {
                Ok(frame) => frame,
                Err(error) => {
                    Logger::error(format_args!(
                        "Erro ao montar notificacao de novo usuario: {error}"
                    ));
                    continue;
                }
            };
            if let Some(session) = sessions.clients.get_mut(&existing_id) {
                if let Err(error) = session.writer.write_all(&frame).await {
                    Logger::error(format_args!(
                        "Erro ao notificar usuario existente sobre novo cliente: {error}"
                    ));
                }
            }
        }
    }

    fn new_user_frame(
        recipient_id: &str,
        client_id: &str,
        public_key: &[u8],
    ) -> Result<Vec<u8>, AppError> {
        let control_content = ControlContent {
            info: "new_user".to_string(),
            data: vec![client_id.to_string(), BASE64_STANDARD.encode(public_key)],
            auth: None,
        };
        let message = Data {
            sender_id: "servidor".to_string(),
            recipient_id: recipient_id.to_string(),
            seq_no: 0,
            nonce: String::new(),
            ciphertext: serde_json::to_string(&control_content)?,
            control: Some(true),
        };

        message.to_frame()
    }

    pub async fn run(&mut self) -> () {
        while let Some(event) = self.receiver.recv().await {
            match event {
                ReaderEvent::Message { client_id, payload } => match self.parse_data(&payload).await {
                    Ok(json) => {
                        let mut sessions = self.sessions.write().await;
                        if json.sender_id != client_id {
                            Logger::warn(format_args!(
                                "Mensagem rejeitada: sender_id nao corresponde a conexao {client_id}"
                            ));
                            continue;
                        }
                        if !sessions.clients.contains_key(&json.recipient_id) {
                            Logger::warn(format_args!(
                                "Mensagem de {client_id} rejeitada: destinatario inexistente"
                            ));
                            continue;
                        }
                        let Some(source) = sessions.clients.get_mut(&client_id) else {
                            Logger::warn(format_args!(
                                "Mensagem recebida de uma sessao inexistente: {client_id}"
                            ));
                            continue;
                        };
                        if let Err(reason) =
                            aceitar_seq_no(&mut source.seq_recv, &json.recipient_id, json.seq_no)
                        {
                            Logger::warn(format_args!(
                                "Mensagem de {client_id} rejeitada por seq_no invalido: {reason}"
                            ));
                            continue;
                        }

                        if let Some(dst) = sessions.clients.get_mut(&json.recipient_id) {
                            match json.to_frame() {
                                Ok(msg_bytes) => {
                                    if let Err(error) = dst.writer.write_all(&msg_bytes).await {
                                        Logger::error(format_args!("Erro ao encaminhar mensagem: {error}"));
                                    }
                                }
                                Err(error) => Logger::error(format_args!("Erro ao serializar mensagem: {error}"))
                            }
                        }
                    },
                    Err(error) => {
                        Logger::warn(format_args!("Mensagem recebida invalida; ignorando: {error}"));
                    }
                },
                ReaderEvent::Disconnected(client_id) => {
                    self.remove_disconnected_client(&client_id).await;
                },
            }
        }
    }

    async fn remove_disconnected_client(&self, client_id: &str) {
        let mut sessions = self.sessions.write().await;
        if sessions.clients.remove(client_id).is_none() {
            return;
        }

        Logger::info(format_args!("Sessao removida: {client_id}"));
        for (recipient_id, session) in sessions.clients.iter_mut() {
            session.seq_recv.remove(client_id);
            let frame = match Self::user_exit_frame(recipient_id, client_id) {
                Ok(frame) => frame,
                Err(error) => {
                    Logger::error(format_args!("Erro ao montar user_exit para {recipient_id}: {error}"));
                    continue;
                }
            };
            if let Err(error) = session.writer.write_all(&frame).await {
                Logger::error(format_args!("Erro ao notificar {recipient_id} sobre a desconexao: {error}"));
            }
        }
    }

    fn user_exit_frame(recipient_id: &str, disconnected_id: &str) -> Result<Vec<u8>, AppError> {
        let control_content = ControlContent {
            info: "user_exit".to_string(),
            data: vec![disconnected_id.to_string()],
            auth: None,
        };
        let message = Data {
            sender_id: "servidor".to_string(),
            recipient_id: recipient_id.to_string(),
            seq_no: 0,
            nonce: String::new(),
            ciphertext: serde_json::to_string(&control_content)?,
            control: Some(true),
        };

        message.to_frame()
    }
}


// Seguindo o padrão do T3 para não dar conflito com o client
// As mensagens devem trafegar como JSON
// Campos de Bytes como o nonce e o ciphertext viajam em base64
// Não tocaremos nesses campos de bytes
#[derive(Serialize, Deserialize)]
struct Data {
    sender_id: String,
    recipient_id: String,
    seq_no: usize,
    nonce: String,
    ciphertext: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    control: Option<bool>,
}

impl Data {
    fn to_bytes(&self) -> Result<Vec<u8>, AppError> {
        let serial: String = serde_json::to_string(self)?;
        Ok(serial.as_bytes().to_vec())
    }

    fn to_frame(&self) -> Result<Vec<u8>, AppError> {
        let payload: Vec<u8> = self.to_bytes()?;
        let frame_len: u32 = u32::try_from(payload.len())
            .map_err(|_| AppError::InvalidFrame("Payload excede o limite do prefixo de tamanho".to_string()))?;
        let mut frame: Vec<u8> = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&frame_len.to_be_bytes());
        frame.extend_from_slice(&payload);
        Ok(frame)
    }
}

#[derive(Serialize, Deserialize)]
struct ControlContent {
    info: String,
    data: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth: Option<AuthData>,
}

#[derive(Serialize, Deserialize)]
struct AuthData {
    id_token: String,
    email: String,
    google_sub: String,
}