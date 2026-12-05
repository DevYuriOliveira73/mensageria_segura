use std::error::Error;
use std::fmt::{Display, Formatter};

#[derive(Debug)]
pub enum AppError {
    Io(std::io::Error),
    Tls(tokio_rustls::rustls::Error),
    SerdeJson(serde_json::Error),
    Reqwest(reqwest::Error),
    Dotenv(dotenvy::Error),
    Config(String),
    OAuth(String),
    Random(String),
    InvalidFrame(String),
    InvalidCallback(String),
    MissingValue(&'static str),
    ChannelClosed,
}

impl Display for AppError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "Erro de entrada ou saída: {error}"),
            Self::Tls(error) => write!(formatter, "Erro TLS: {error}"),
            Self::SerdeJson(error) => write!(formatter, "Erro ao processar JSON: {error}"),
            Self::Reqwest(error) => write!(formatter, "Erro HTTP: {error}"),
            Self::Dotenv(error) => write!(formatter, "Erro ao carregar variáveis de ambiente: {error}"),
            Self::Config(message) => write!(formatter, "Erro de configuração: {message}"),
            Self::OAuth(message) => write!(formatter, "Erro de OAuth/OIDC: {message}"),
            Self::Random(message) => write!(formatter, "Erro ao gerar dados aleatórios: {message}"),
            Self::InvalidFrame(message) => write!(formatter, "Frame inválido: {message}"),
            Self::InvalidCallback(message) => write!(formatter, "Callback OAuth inválido: {message}"),
            Self::MissingValue(name) => write!(formatter, "Valor obrigatório ausente: {name}"),
            Self::ChannelClosed => write!(formatter, "O canal de comunicação foi encerrado"),
        }
    }
}

impl Error for AppError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Tls(error) => Some(error),
            Self::SerdeJson(error) => Some(error),
            Self::Reqwest(error) => Some(error),
            Self::Dotenv(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for AppError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<tokio_rustls::rustls::Error> for AppError {
    fn from(error: tokio_rustls::rustls::Error) -> Self {
        Self::Tls(error)
    }
}

impl From<serde_json::Error> for AppError {
    fn from(error: serde_json::Error) -> Self {
        Self::SerdeJson(error)
    }
}

impl From<reqwest::Error> for AppError {
    fn from(error: reqwest::Error) -> Self {
        Self::Reqwest(error)
    }
}

impl From<dotenvy::Error> for AppError {
    fn from(error: dotenvy::Error) -> Self {
        Self::Dotenv(error)
    }
}
