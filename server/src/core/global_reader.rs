use tokio::{io::{AsyncReadExt, ReadHalf}, net::TcpStream, sync::mpsc::Sender};
use tokio_rustls::server::TlsStream;
use crate::logger::Logger;

#[derive(Clone)]
pub struct GlobalReader {
    sender: Sender<Vec<u8>>,
}

impl GlobalReader {
    pub fn new(sender: Sender<Vec<u8>>) -> Self {
        Self { sender }
    }

    pub fn register(&self, mut reader: ReadHalf<TlsStream<TcpStream>>) -> () {
        let sender: Sender<Vec<u8>> = self.sender.clone();
        tokio::spawn(async move {
            let mut pending: Vec<u8> = Vec::new();
            loop {
                let mut buffer: [u8; 1024] = [0u8; 1024];

                match reader.read(&mut buffer).await {
                    Ok(0) => {
                        Logger::info("Usuario desconectado");
                        break;
                    },
                    Ok(n) => {
                        pending.extend_from_slice(&buffer[..n]);

                        while pending.len() >= 4 {
                            let tcp_frame_len: usize =
                                u32::from_be_bytes([
                                    pending[0],
                                    pending[1],
                                    pending[2],
                                    pending[3],
                                ]) as usize;

                            if pending.len() < 4 + tcp_frame_len {
                                break;
                            }

                            let payload: Vec<u8> = pending[4..4 + tcp_frame_len].to_vec();
                            pending.drain(..4 + tcp_frame_len);

                            if sender.send(payload).await.is_err() {
                                Logger::error("O canal de mensagens foi encerrado");
                                return;
                            }
                        }
                    },
                    Err(e) => {
                        Logger::error(format_args!("Erro ao ler dados do cliente TLS: {e}"));
                        break;
                    }
                }
            }
        });
    }
}