use serde::{Deserialize, Serialize};
use tokio::{io::{AsyncWrite, AsyncWriteExt}, sync::mpsc::Receiver};
use std::sync::{Arc};
use tokio::sync::RwLock;
use base64::{Engine, prelude::BASE64_STANDARD};

use crate::core::session::ClientRegistry;
use crate::error::AppError;
use crate::logger::Logger;

pub struct Dispatcher {
    receiver: Receiver<Vec<u8>>,
    sessions: Arc<RwLock<ClientRegistry>>
}

impl Dispatcher {
    pub fn new(receiver: Receiver<Vec<u8>>, sessions: Arc<RwLock<ClientRegistry>>) -> Self {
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
        client_id: &str,
    ) -> Result<(), AppError> {
        let control_content: ControlContent = ControlContent {
            info: "connection_success".to_string(),
            data: vec![client_id.to_string()],
        };
        let ciphertext: String = serde_json::to_string(&control_content)?;

        let message: Data = Data {
            sender_id: "servidor".to_string(),
            recipient_id: client_id.to_string(),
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
        let control_content: ControlContent = ControlContent {
            info: "new_user".to_string(),
            data: vec![client_id.to_string(), BASE64_STANDARD.encode(public_key)],
        };

        let ciphertext: String = match serde_json::to_string(&control_content) {
            Ok(ciphertext) => ciphertext,
            Err(error) => {
                Logger::error(format_args!("Erro ao serializar mensagem de controle: {error}"));
                return;
            }
        };

        let mut sessions = sessions.write().await;
        for (recipient_id, session) in sessions.clients.iter_mut() {
            let message: Data = Data {
                sender_id: "servidor".to_string(),
                recipient_id: recipient_id.clone(),
                seq_no: 0,
                nonce: String::new(),
                ciphertext: ciphertext.clone(),
                control: Some(true),
            };

            match message.to_frame() {
                Ok(frame) => {
                    if let Err(error) = session.writer.write_all(&frame).await {
                        Logger::error(format_args!("Erro ao encaminhar mensagem de controle: {error}"));
                    }
                }
                Err(error) => Logger::error(format_args!("Erro ao montar mensagem de controle: {error}"))
            }
        }
    }

    pub async fn run(&mut self) -> () {
        while let Some(data) = self.receiver.recv().await {
            match self.parse_data(&data).await {
                Ok(json) => {
                    let mut sessions = self.sessions.write().await;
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
            }
            
        }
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
}