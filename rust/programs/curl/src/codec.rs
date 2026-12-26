use std::{fmt, io};

use crate::message::{HttpRequest, HttpResponse};

/// Turns requests into the bytes of a protocol.
pub trait Encoder {
    /// Appends the encoded `request` to `output`.
    fn encode(&mut self, request: &HttpRequest, output: &mut Vec<u8>) -> Result<(), HttpError>;
}

/// Turns the bytes of a protocol into responses.
pub trait Decoder {
    /// Consumes received bytes and returns the response once complete.
    /// Bytes to send back go to `output`, even on failure.
    fn decode(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<Option<HttpResponse>, HttpError>;

    /// Handles the end of the connection, which ends some responses.
    fn finish(&mut self) -> Result<HttpResponse, HttpError>;
}

/// An encoder and a decoder that share state.
pub trait Codec: Encoder + Decoder {}

impl<T: Encoder + Decoder> Codec for T {}

#[derive(Debug, PartialEq, Eq)]
pub enum HttpError {
    InvalidRequest(&'static str),
    /// The previous response is not complete yet.
    Busy,
    /// The connection does not take new requests.
    Closed,
    Protocol(&'static str),
    /// The peer reset the request, with an HTTP/2 error code.
    Reset(u32),
    /// The connection closed before any response.
    EmptyReply,
    UnexpectedEof,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::InvalidRequest(reason) => write!(f, "invalid request: {reason}"),
            HttpError::Busy => write!(f, "a response is still pending"),
            HttpError::Closed => write!(f, "connection closed to new requests"),
            HttpError::Protocol(reason) => write!(f, "protocol error: {reason}"),
            HttpError::Reset(code) => write!(f, "request reset by the peer (code {code})"),
            HttpError::EmptyReply => write!(f, "empty reply from server"),
            HttpError::UnexpectedEof => write!(f, "connection closed before the response ended"),
        }
    }
}

impl std::error::Error for HttpError {}

impl From<HttpError> for io::Error {
    fn from(error: HttpError) -> Self {
        let kind = match error {
            HttpError::InvalidRequest(_) => io::ErrorKind::InvalidInput,
            HttpError::Busy => io::ErrorKind::ResourceBusy,
            HttpError::Closed => io::ErrorKind::NotConnected,
            HttpError::Protocol(_) => io::ErrorKind::InvalidData,
            HttpError::Reset(_) => io::ErrorKind::ConnectionReset,
            HttpError::EmptyReply | HttpError::UnexpectedEof => io::ErrorKind::UnexpectedEof,
        };
        io::Error::new(kind, error)
    }
}
