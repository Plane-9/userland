use std::mem;

use crate::{
    codec::{Decoder, Encoder, HttpError},
    message::{HttpRequest, HttpResponse, HttpVersion, header_values, is_token, parse_status},
};

const MAX_HEAD_SIZE: usize = 64 * 1024;

pub struct Http1 {
    version: HttpVersion,
    state: State,
    /// Received bytes that do not make a whole line yet.
    buffer: Vec<u8>,
    head_size: usize,
    head: bool,
    response: Option<HttpResponse>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    StatusLine,
    Headers,
    Body { remaining: usize },
    BodyUntilClose,
    ChunkSize,
    ChunkData { remaining: usize },
    ChunkEnd,
    Trailers,
    Closed,
}

impl Http1 {
    pub fn v1_0() -> Self {
        Self::new(HttpVersion::Http1)
    }

    pub fn v1_1() -> Self {
        Self::new(HttpVersion::Http11)
    }

    fn new(version: HttpVersion) -> Self {
        Self {
            version,
            state: State::Idle,
            buffer: Vec::new(),
            head_size: 0,
            head: false,
            response: None,
        }
    }

    fn response(&mut self) -> &mut HttpResponse {
        self.response.as_mut().expect("status line already parsed")
    }

    /// Takes a line from `input`, or returns `None` if it is incomplete.
    fn take_line(&mut self, input: &mut &[u8]) -> Result<Option<String>, HttpError> {
        let end = input.iter().position(|&b| b == b'\n');
        let taken = end.map_or(input.len(), |end| end + 1);
        self.head_size += taken;
        if self.head_size > MAX_HEAD_SIZE {
            return Err(HttpError::Protocol("response head too large"));
        }
        self.buffer.extend_from_slice(&input[..taken]);
        *input = &input[taken..];
        if end.is_none() {
            return Ok(None);
        }

        let line = mem::take(&mut self.buffer);
        let line = &line[..line.len() - 1];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        Ok(Some(String::from_utf8_lossy(line).into_owned()))
    }

    /// Takes up to `remaining` body bytes off `input` and returns how many are still missing.
    fn take_body(&mut self, input: &mut &[u8], remaining: usize) -> usize {
        let (body, rest) = input.split_at(remaining.min(input.len()));
        self.response().body.extend_from_slice(body);
        *input = rest;
        remaining - body.len()
    }

    fn parse_header(&mut self, line: &str) -> Result<(), HttpError> {
        let headers = &mut self.response().headers;
        if line.starts_with([' ', '\t']) {
            let (_, value) = headers
                .last_mut()
                .ok_or(HttpError::Protocol("invalid header"))?;
            value.push(' ');
            value.push_str(line.trim());
            return Ok(());
        }
        match line.split_once(':') {
            Some((name, value)) if is_token(name) => {
                headers.push((name.to_string(), value.trim().to_string()));
                Ok(())
            }
            _ => Err(HttpError::Protocol("invalid header")),
        }
    }

    /// Returns the state after the headers, or `None` if there is no body.
    fn body_state(&mut self) -> Result<Option<State>, HttpError> {
        let head = self.head;
        let response = self.response();
        if head || matches!(response.status_code(), 204 | 304) {
            return Ok(None);
        }

        let mut encodings = header_values(&response.headers, "transfer-encoding");
        if let Some(encoding) = encodings.next() {
            if !encoding.eq_ignore_ascii_case("chunked") || encodings.next().is_some() {
                return Err(HttpError::Protocol("unsupported transfer-encoding"));
            }
            return Ok(Some(State::ChunkSize));
        }

        Ok(match response.content_length()? {
            Some(0) => None,
            Some(remaining) => Some(State::Body { remaining }),
            None => Some(State::BodyUntilClose),
        })
    }

    /// Advances through `input` until it runs out or the response ends.
    fn advance(&mut self, input: &mut &[u8]) -> Result<Option<HttpResponse>, HttpError> {
        while !input.is_empty() {
            let next = match self.state {
                State::Idle | State::Closed => {
                    return Err(HttpError::Protocol("unexpected data"));
                }
                State::Body { remaining } => match self.take_body(input, remaining) {
                    0 => None,
                    remaining => Some(State::Body { remaining }),
                },
                State::BodyUntilClose => {
                    self.take_body(input, usize::MAX);
                    Some(State::BodyUntilClose)
                }
                State::ChunkData { remaining } => match self.take_body(input, remaining) {
                    0 => Some(State::ChunkEnd),
                    remaining => Some(State::ChunkData { remaining }),
                },
                _ => match self.take_line(input)? {
                    Some(line) => self.parse_line(&line)?,
                    None => return Ok(None),
                },
            };
            match next {
                Some(state) => self.state = state,
                None => {
                    self.state = State::Idle;
                    return Ok(self.response.take());
                }
            }
        }
        Ok(None)
    }

    fn parse_line(&mut self, line: &str) -> Result<Option<State>, HttpError> {
        let next = match self.state {
            State::StatusLine => {
                self.response = Some(parse_status_line(line)?);
                State::Headers
            }
            State::Headers if !line.is_empty() => {
                self.parse_header(line)?;
                State::Headers
            }
            State::Headers => match self.response().status_code() {
                101 => return Err(HttpError::Protocol("unexpected protocol switch")),
                100..200 => State::StatusLine,
                _ => return self.body_state(),
            },
            State::ChunkSize => {
                // The size limit is only for the headers.
                self.head_size = 0;
                match parse_chunk_size(line)? {
                    0 => State::Trailers,
                    remaining => State::ChunkData { remaining },
                }
            }
            State::ChunkEnd if line.is_empty() => State::ChunkSize,
            State::ChunkEnd => return Err(HttpError::Protocol("invalid chunk")),
            State::Trailers if line.is_empty() => return Ok(None),
            State::Trailers => State::Trailers,
            _ => unreachable!("state without lines"),
        };
        Ok(Some(next))
    }
}

impl Encoder for Http1 {
    fn encode(&mut self, request: &HttpRequest, output: &mut Vec<u8>) -> Result<(), HttpError> {
        match self.state {
            State::Idle => {}
            State::Closed => return Err(HttpError::Closed),
            _ => return Err(HttpError::Busy),
        }
        request.validate()?;

        let mut head = format!(
            "{} {} {}\r\n",
            request.method(),
            request.path(),
            self.version.as_str()
        );
        for (name, value) in request.headers() {
            if !name.eq_ignore_ascii_case("content-length")
                && !name.eq_ignore_ascii_case("transfer-encoding")
            {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
        }
        if let Some(length) = request.content_length() {
            head.push_str(&format!("Content-Length: {length}\r\n"));
        }
        head.push_str("\r\n");

        output.extend_from_slice(head.as_bytes());
        output.extend_from_slice(request.body());
        self.state = State::StatusLine;
        self.head_size = 0;
        self.head = request.is_head();
        Ok(())
    }
}

impl Decoder for Http1 {
    fn decode(
        &mut self,
        mut input: &[u8],
        _output: &mut Vec<u8>,
    ) -> Result<Option<HttpResponse>, HttpError> {
        let result = self.advance(&mut input);
        // Bytes past the response could be taken for the next one.
        if result.is_err() || !input.is_empty() {
            self.state = State::Closed;
        }
        result
    }

    fn finish(&mut self) -> Result<HttpResponse, HttpError> {
        let state = mem::replace(&mut self.state, State::Closed);
        match self.response.take() {
            Some(response) if state == State::BodyUntilClose => Ok(response),
            None if state == State::StatusLine && self.buffer.is_empty() => {
                Err(HttpError::EmptyReply)
            }
            _ => Err(HttpError::UnexpectedEof),
        }
    }
}

fn parse_status_line(line: &str) -> Result<HttpResponse, HttpError> {
    let mut parts = line.splitn(3, ' ');
    let version = match parts.next() {
        Some("HTTP/1.0") => HttpVersion::Http1,
        Some("HTTP/1.1") => HttpVersion::Http11,
        _ => return Err(HttpError::Protocol("unsupported HTTP version")),
    };
    let status_code = parse_status(parts.next().unwrap_or(""))?;
    let reason_phrase = parts.next().unwrap_or("");
    Ok(HttpResponse::new(version, status_code, reason_phrase))
}

fn parse_chunk_size(line: &str) -> Result<usize, HttpError> {
    let digits = line.split(';').next().unwrap_or("").trim();
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(HttpError::Protocol("invalid chunk size"));
    }
    usize::from_str_radix(digits, 16).map_err(|_| HttpError::Protocol("invalid chunk size"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decodes `input` split at every possible size of buffer, which must not matter.
    fn decode(input: &str) -> Result<HttpResponse, HttpError> {
        let mut results = (1..=input.len()).map(|size| {
            let mut codec = Http1::v1_1();
            codec.encode(&HttpRequest::get("/"), &mut Vec::new())?;
            for chunk in input.as_bytes().chunks(size) {
                if let Some(response) = codec.decode(chunk, &mut Vec::new())? {
                    return Ok(response);
                }
            }
            codec.finish()
        });
        let first = results.next().unwrap();
        assert!(results.all(|result| result == first));
        first
    }

    fn encode(mut codec: Http1, request: &HttpRequest) -> String {
        let mut output = Vec::new();
        codec.encode(request, &mut output).unwrap();
        String::from_utf8(output).unwrap()
    }

    #[test]
    fn encodes_both_versions() {
        let mut request = HttpRequest::get("/a");
        request.set_header("Host", "x".to_string());
        assert_eq!(
            encode(Http1::v1_0(), &request),
            "GET /a HTTP/1.0\r\nHost: x\r\n\r\n"
        );
        assert_eq!(
            encode(Http1::v1_1(), &request),
            "GET /a HTTP/1.1\r\nHost: x\r\n\r\n"
        );
    }

    #[test]
    fn encoder_frames_the_body() {
        let mut request = HttpRequest::post("/");
        request.set_header("content-length", "99".to_string());
        request.set_body(vec![b'x'; 5000]);
        let encoded = encode(Http1::v1_1(), &request);
        let (head, body) = encoded.split_once("\r\n\r\n").unwrap();
        assert_eq!(head, "POST / HTTP/1.1\r\nContent-Length: 5000");
        assert_eq!(body.len(), 5000);
    }

    #[test]
    fn rejects_header_injection() {
        let mut request = HttpRequest::get("/");
        request.set_header("X", "a\r\nY: b".to_string());
        assert_eq!(
            Http1::v1_1().encode(&request, &mut Vec::new()),
            Err(HttpError::InvalidRequest("header value"))
        );
    }

    #[test]
    fn decodes_content_length() {
        let response = decode("HTTP/1.1 200 All OK\r\nContent-Length:3\r\n\r\na\r\n").unwrap();
        assert_eq!(response.reason_phrase(), "All OK");
        assert_eq!(response.body(), b"a\r\n");
    }

    #[test]
    fn head_has_no_body() {
        let mut codec = Http1::v1_1();
        let request = HttpRequest::new("HEAD", "/");
        codec.encode(&request, &mut Vec::new()).unwrap();
        let response = codec
            .decode(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
                &mut Vec::new(),
            )
            .unwrap()
            .unwrap();
        assert!(response.body().is_empty());
    }

    #[test]
    fn decodes_until_close() {
        let response = decode("HTTP/1.0 200 OK\r\n\r\nline\r\nline\n").unwrap();
        assert_eq!(response.version(), HttpVersion::Http1);
        assert_eq!(response.body(), b"line\r\nline\n");
    }

    #[test]
    fn decodes_chunks() {
        let response = decode(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
             3;x=y\r\nabc\r\nA\r\n0123456789\r\n0\r\nTrailer: 1\r\n\r\n",
        )
        .unwrap();
        assert_eq!(response.body(), b"abc0123456789");
    }

    #[test]
    fn skips_interim_responses() {
        let response = decode("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 \r\n\r\n").unwrap();
        assert_eq!(response.status_code(), 204);
    }

    #[test]
    fn rejects_bad_responses() {
        assert_eq!(
            decode("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc"),
            Err(HttpError::UnexpectedEof)
        );
        for input in [
            "HTTP/3 200 OK\r\n",
            "HTTP/1.1 +20 OK\r\n",
            "HTTP/1.1 200 OK\r\nno colon\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+1\r\n",
        ] {
            assert!(matches!(decode(input), Err(HttpError::Protocol(_))));
        }
    }

    #[test]
    fn connection_can_be_reused() {
        let mut codec = Http1::v1_1();
        for _ in 0..2 {
            let request = HttpRequest::get("/");
            codec.encode(&request, &mut Vec::new()).unwrap();
            assert_eq!(
                codec.encode(&request, &mut Vec::new()),
                Err(HttpError::Busy)
            );
            let response = codec
                .decode(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                    &mut Vec::new(),
                )
                .unwrap();
            assert!(response.is_some());
        }
    }

    #[test]
    fn extra_data_closes_the_connection() {
        let mut codec = Http1::v1_1();
        let request = HttpRequest::get("/");
        codec.encode(&request, &mut Vec::new()).unwrap();
        let input = b"HTTP/1.1 204 No Content\r\n\r\nHTTP/1.1 200 OK\r\n";
        let response = codec.decode(input, &mut Vec::new()).unwrap().unwrap();
        assert_eq!(response.status_code(), 204);
        assert_eq!(
            codec.encode(&request, &mut Vec::new()),
            Err(HttpError::Closed)
        );
    }
}
