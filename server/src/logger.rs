use std::fmt::Display;
use std::io::{self, Write};

pub struct Logger;

#[derive(Clone, Copy)]
enum LogLevel {
    Info,
    Warn,
    Error,
}

impl Logger {
    pub fn info(message: impl Display) {
        Self::log(LogLevel::Info, message);
    }

    pub fn warn(message: impl Display) {
        Self::log(LogLevel::Warn, message);
    }

    pub fn error(message: impl Display) {
        Self::log(LogLevel::Error, message);
    }

    fn log(level: LogLevel, message: impl Display) {
        let (label, color) = match level {
            LogLevel::Info => ("INFO ", "\x1b[32m"),
            LogLevel::Warn => ("WARN ", "\x1b[33m"),
            LogLevel::Error => ("ERROR", "\x1b[31m"),
        };
        let line: String = format!("{color}[{label}]\x1b[0m {message}");

        match level {
            LogLevel::Error => {
                let _ = writeln!(io::stderr().lock(), "{line}");
            }
            LogLevel::Info | LogLevel::Warn => {
                let _ = writeln!(io::stdout().lock(), "{line}");
            }
        }
    }
}
