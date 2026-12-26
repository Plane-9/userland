use std::{fmt, io};

use crate::{codec::HttpError, url::UrlError};

/// An error, with its curl exit code.
#[derive(Debug)]
pub struct Error {
    pub code: u8,
    message: String,
}

impl Error {
    pub const RESOLVE: u8 = 6;
    pub const CONNECT: u8 = 7;
    pub const HTTP2: u8 = 16;
    pub const HTTP_RETURNED: u8 = 22;
    pub const WRITE: u8 = 23;
    pub const READ: u8 = 26;
    pub const TOO_MANY_REDIRECTS: u8 = 47;
    const UNSUPPORTED_PROTOCOL: u8 = 1;
    const MALFORMED_URL: u8 = 3;
    const WEIRD_REPLY: u8 = 8;
    const PARTIAL: u8 = 18;
    const TLS: u8 = 35;
    const EMPTY_REPLY: u8 = 52;
    const RECEIVE: u8 = 56;
    const CERTIFICATE: u8 = 60;
    const HTTP2_STREAM: u8 = 92;

    pub fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn tls(error: io::Error) -> Self {
        match tls_error(&error) {
            Some(rustls::Error::InvalidCertificate(_)) => {
                Self::new(Self::CERTIFICATE, error.to_string())
            }
            _ => Self::new(Self::TLS, format!("TLS connect error: {error}")),
        }
    }

    pub fn exchange(error: io::Error) -> Self {
        let http = error
            .get_ref()
            .and_then(|error| error.downcast_ref::<HttpError>());
        let code = match http {
            Some(HttpError::EmptyReply) => Self::EMPTY_REPLY,
            Some(HttpError::UnexpectedEof) => Self::PARTIAL,
            Some(HttpError::Reset(_)) => Self::HTTP2_STREAM,
            Some(HttpError::InvalidRequest(_)) => Self::MALFORMED_URL,
            Some(_) => Self::WEIRD_REPLY,
            None => Self::RECEIVE,
        };
        Self::new(code, error.to_string())
    }
}

fn tls_error(error: &io::Error) -> Option<&rustls::Error> {
    error.get_ref()?.downcast_ref()
}

impl From<UrlError> for Error {
    fn from(error: UrlError) -> Self {
        let code = match error {
            UrlError::UnsupportedScheme(_) => Self::UNSUPPORTED_PROTOCOL,
            UrlError::Malformed(_) => Self::MALFORMED_URL,
        };
        Self::new(code, error.to_string())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "({}) {}", self.code, self.message)
    }
}
