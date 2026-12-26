use std::io::{self, Read, Write};

use crate::{
    codec::Codec,
    message::{HttpRequest, HttpResponse},
};

/// An HTTP connection over any byte stream.
pub struct Connection<S> {
    stream: S,
    codec: Box<dyn Codec>,
}

impl<S: Read + Write> Connection<S> {
    pub fn new(stream: S, codec: Box<dyn Codec>) -> Self {
        Self { stream, codec }
    }

    pub fn send_and_receive(&mut self, request: &HttpRequest) -> io::Result<HttpResponse> {
        let mut output = Vec::new();
        self.codec.encode(request, &mut output)?;
        self.send(&output)?;

        let mut buffer = [0; 4096];
        loop {
            let n = match self.stream.read(&mut buffer) {
                Ok(0) => return Ok(self.codec.finish()?),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };

            output.clear();
            let decoded = self.codec.decode(&buffer[..n], &mut output);
            let sent = self.send(&output);
            // A complete response is valid even if the send failed.
            if let Some(response) = decoded? {
                return Ok(response);
            }
            sent?;
        }
    }

    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.stream.write_all(bytes)?;
        self.stream.flush()
    }
}
