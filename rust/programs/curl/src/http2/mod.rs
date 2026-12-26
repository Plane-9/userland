mod frame;
mod hpack;
mod tables;

use std::mem;

use crate::{
    codec::{Decoder, Encoder, HttpError},
    message::{HttpRequest, HttpResponse, HttpVersion, header_values, parse_status},
};
use frame::FrameHeader;
use hpack::HpackDecoder;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// The default maximum frame size, which this client never changes.
const MAX_FRAME_SIZE: usize = 16 * 1024;
const MAX_HEADER_BLOCK_SIZE: usize = 64 * 1024;
const MAX_WINDOW: i64 = i32::MAX as i64;
const MAX_STREAM_ID: u32 = i32::MAX as u32;

/// Headers that only make sense in HTTP/1, or that the encoder writes itself.
const SKIPPED_HEADERS: [&str; 9] = [
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "http2-settings",
    "te",
];

/// HTTP/2, with one request at a time and no upgrade: the peer must already expect HTTP/2.
pub struct Http2 {
    scheme: &'static str,
    preface_sent: bool,
    settings_received: bool,
    closed: bool,
    next_stream: u32,
    /// Received bytes of an incomplete frame.
    buffer: Vec<u8>,
    hpack: HpackDecoder,
    header_block: Option<HeaderBlock>,
    max_send_frame: usize,
    initial_window: i64,
    window: i64,
    exchange: Option<Exchange>,
}

struct Exchange {
    stream: u32,
    head: bool,
    window: i64,
    /// Body bytes that wait for the peer to open its window.
    unsent: Vec<u8>,
    response: Option<HttpResponse>,
}

struct HeaderBlock {
    stream: u32,
    end_stream: bool,
    bytes: Vec<u8>,
}

impl Http2 {
    /// `scheme` is `http`, or `https` if the connection is over TLS.
    pub fn new(scheme: &'static str) -> Self {
        Self {
            scheme,
            preface_sent: false,
            settings_received: false,
            closed: false,
            next_stream: 1,
            buffer: Vec::new(),
            hpack: HpackDecoder::new(),
            header_block: None,
            max_send_frame: MAX_FRAME_SIZE,
            initial_window: 65_535,
            window: 65_535,
            exchange: None,
        }
    }

    fn encode_headers(&self, request: &HttpRequest) -> Vec<u8> {
        let mut block = Vec::new();
        if !self.preface_sent {
            hpack::encode_empty_table(&mut block);
        }
        hpack::encode_field(":method", request.method(), &mut block);
        hpack::encode_field(":scheme", self.scheme, &mut block);
        if let Some(host) = header_values(request.headers(), "host").next() {
            hpack::encode_field(":authority", host.trim(), &mut block);
        }
        hpack::encode_field(":path", request.path(), &mut block);
        for (name, value) in request.headers() {
            let name = name.to_ascii_lowercase();
            if !SKIPPED_HEADERS.contains(&name.as_str()) {
                hpack::encode_field(&name, value.trim(), &mut block);
            }
        }
        if let Some(length) = request.content_length() {
            hpack::encode_field("content-length", &length.to_string(), &mut block);
        }
        block
    }

    /// Sends as much of the pending body as the windows of the peer allow.
    fn send_body(&mut self, output: &mut Vec<u8>) {
        let Some(exchange) = &mut self.exchange else {
            return;
        };
        let allowed = self.window.min(exchange.window).max(0) as usize;
        let size = allowed.min(exchange.unsent.len());
        let rest = exchange.unsent.split_off(size);
        let body = mem::replace(&mut exchange.unsent, rest);

        let mut chunks = body.chunks(self.max_send_frame).peekable();
        while let Some(chunk) = chunks.next() {
            let last = chunks.peek().is_none() && exchange.unsent.is_empty();
            let flags = if last { frame::END_STREAM } else { 0 };
            frame::write(frame::DATA, flags, exchange.stream, chunk, output);
        }
        self.window -= size as i64;
        exchange.window -= size as i64;
    }

    /// Handles every whole frame of `input` and returns how much of it was used.
    fn receive(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(usize, Option<HttpResponse>), HttpError> {
        let mut used = 0;
        let mut response = None;
        while let Some(header) = FrameHeader::parse(&input[used..]) {
            if !self.settings_received && header.kind != frame::SETTINGS {
                return Err(HttpError::Protocol("peer does not speak HTTP/2"));
            }
            if header.length > MAX_FRAME_SIZE {
                return Err(HttpError::Protocol("frame too large"));
            }
            let start = used + frame::HEADER_SIZE;
            let Some(payload) = input.get(start..start + header.length) else {
                break;
            };
            used = start + header.length;
            if let Some(complete) = self.receive_frame(&header, payload, output)? {
                response = Some(complete);
            }
        }
        Ok((used, response))
    }

    fn receive_frame(
        &mut self,
        header: &FrameHeader,
        payload: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<Option<HttpResponse>, HttpError> {
        if self.header_block.is_some() && header.kind != frame::CONTINUATION {
            return Err(HttpError::Protocol("interrupted header block"));
        }
        self.check_stream(header)?;

        match header.kind {
            frame::DATA => return self.receive_data(header, payload, output),
            frame::HEADERS => {
                let mut fragment = strip_padding(header, payload)?;
                if header.has(frame::PRIORITY) {
                    fragment = fragment
                        .get(5..)
                        .ok_or(HttpError::Protocol("invalid HEADERS frame"))?;
                }
                self.header_block = Some(HeaderBlock {
                    stream: header.stream,
                    end_stream: header.has(frame::END_STREAM),
                    bytes: Vec::new(),
                });
                return self.receive_fragment(header, fragment, output);
            }
            frame::CONTINUATION => return self.receive_fragment(header, payload, output),
            frame::RST_STREAM => {
                check_length(payload, 4)?;
                if self.is_current(header.stream) {
                    self.exchange = None;
                    return Err(HttpError::Reset(frame::read_u32(payload)));
                }
            }
            frame::SETTINGS => self.receive_settings(header, payload, output)?,
            frame::PUSH_PROMISE => return Err(HttpError::Protocol("unexpected push")),
            frame::PING => {
                check_length(payload, 8)?;
                if !header.has(frame::ACK) {
                    frame::write(frame::PING, frame::ACK, 0, payload, output);
                }
            }
            frame::GOAWAY => {
                if payload.len() < 8 {
                    return Err(HttpError::Protocol("invalid GOAWAY frame"));
                }
                self.closed = true;
                let last_stream = frame::read_u31(payload);
                if self
                    .exchange
                    .as_ref()
                    .is_some_and(|e| e.stream > last_stream)
                {
                    self.exchange = None;
                    return Err(HttpError::Reset(frame::read_u32(&payload[4..])));
                }
            }
            frame::WINDOW_UPDATE => {
                check_length(payload, 4)?;
                self.receive_window_update(header.stream, frame::read_u31(payload) as i64)?;
                self.send_body(output);
            }
            _ => {}
        }
        Ok(None)
    }

    fn check_stream(&self, header: &FrameHeader) -> Result<(), HttpError> {
        let valid = match header.kind {
            frame::SETTINGS | frame::PING | frame::GOAWAY => header.stream == 0,
            frame::DATA | frame::HEADERS | frame::RST_STREAM => self.was_opened(header.stream),
            frame::WINDOW_UPDATE => header.stream == 0 || self.was_opened(header.stream),
            frame::CONTINUATION => self
                .header_block
                .as_ref()
                .is_some_and(|block| block.stream == header.stream),
            _ => true,
        };
        if valid {
            Ok(())
        } else {
            Err(HttpError::Protocol("frame on the wrong stream"))
        }
    }

    fn was_opened(&self, stream: u32) -> bool {
        stream % 2 == 1 && stream < self.next_stream
    }

    fn is_current(&self, stream: u32) -> bool {
        self.exchange.as_ref().is_some_and(|e| e.stream == stream)
    }

    fn receive_data(
        &mut self,
        header: &FrameHeader,
        payload: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<Option<HttpResponse>, HttpError> {
        let data = strip_padding(header, payload)?;
        let end_stream = header.has(frame::END_STREAM);
        let increment = (payload.len() as u32).to_be_bytes();
        if !payload.is_empty() {
            frame::write(frame::WINDOW_UPDATE, 0, 0, &increment, output);
        }

        let Some(exchange) = self.exchange.as_mut().filter(|e| e.stream == header.stream) else {
            return Ok(None);
        };
        let Some(response) = &mut exchange.response else {
            return Err(HttpError::Protocol("body before headers"));
        };
        response.body.extend_from_slice(data);
        if end_stream {
            return self.complete(output);
        }
        if !payload.is_empty() {
            frame::write(frame::WINDOW_UPDATE, 0, header.stream, &increment, output);
        }
        Ok(None)
    }

    /// Adds a fragment to the header block and handles the block if it was the last one.
    fn receive_fragment(
        &mut self,
        header: &FrameHeader,
        fragment: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<Option<HttpResponse>, HttpError> {
        let Some(mut block) = self.header_block.take() else {
            return Err(HttpError::Protocol("unexpected CONTINUATION frame"));
        };
        block.bytes.extend_from_slice(fragment);
        if block.bytes.len() > MAX_HEADER_BLOCK_SIZE {
            return Err(HttpError::Protocol("response head too large"));
        }
        if !header.has(frame::END_HEADERS) {
            self.header_block = Some(block);
            return Ok(None);
        }

        // Every block updates the table, even an unwanted one.
        let fields = self.hpack.decode(&block.bytes)?;
        let Some(exchange) = self.exchange.as_mut().filter(|e| e.stream == block.stream) else {
            return Ok(None);
        };
        if exchange.response.is_none() {
            let response = parse_head(fields)?;
            if !response.is_interim() {
                exchange.response = Some(response);
            } else if block.end_stream {
                return Err(HttpError::Protocol("interim response ends the stream"));
            }
        } else if !block.end_stream {
            return Err(HttpError::Protocol("trailers do not end the stream"));
        }

        if block.end_stream {
            self.complete(output)
        } else {
            Ok(None)
        }
    }

    fn complete(&mut self, output: &mut Vec<u8>) -> Result<Option<HttpResponse>, HttpError> {
        let Some(exchange) = self.exchange.take() else {
            return Ok(None);
        };
        if !exchange.unsent.is_empty() {
            let code = frame::CANCEL.to_be_bytes();
            frame::write(frame::RST_STREAM, 0, exchange.stream, &code, output);
        }
        if let Some(response) = &exchange.response
            && response.status_code() != 304
            && !exchange.head
            && let Some(length) = response.content_length()?
            && length != response.body.len()
        {
            return Err(HttpError::Protocol("body does not match content-length"));
        }
        Ok(exchange.response)
    }

    fn receive_settings(
        &mut self,
        header: &FrameHeader,
        payload: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), HttpError> {
        self.settings_received = true;
        if header.has(frame::ACK) {
            return check_length(payload, 0);
        }
        let (settings, rest) = payload.as_chunks::<6>();
        if !rest.is_empty() {
            return Err(HttpError::Protocol("invalid SETTINGS frame"));
        }

        for setting in settings {
            let value = frame::read_u32(&setting[2..]);
            match u16::from_be_bytes([setting[0], setting[1]]) {
                frame::SETTING_INITIAL_WINDOW_SIZE => {
                    let value = value as i64;
                    if value > MAX_WINDOW {
                        return Err(HttpError::Protocol("window too large"));
                    }
                    let change = value - self.initial_window;
                    self.initial_window = value;
                    if let Some(exchange) = &mut self.exchange {
                        exchange.window = grow_window(exchange.window, change)?;
                    }
                }
                frame::SETTING_MAX_FRAME_SIZE => {
                    if !(1 << 14..1 << 24).contains(&value) {
                        return Err(HttpError::Protocol("invalid maximum frame size"));
                    }
                    self.max_send_frame = value as usize;
                }
                _ => {}
            }
        }
        frame::write(frame::SETTINGS, frame::ACK, 0, &[], output);
        self.send_body(output);
        Ok(())
    }

    fn receive_window_update(&mut self, stream: u32, increment: i64) -> Result<(), HttpError> {
        if increment == 0 {
            return Err(HttpError::Protocol("empty window update"));
        }
        if stream == 0 {
            self.window = grow_window(self.window, increment)?;
        } else if let Some(exchange) = self.exchange.as_mut().filter(|e| e.stream == stream) {
            exchange.window = grow_window(exchange.window, increment)?;
        }
        Ok(())
    }
}

impl Encoder for Http2 {
    fn encode(&mut self, request: &HttpRequest, output: &mut Vec<u8>) -> Result<(), HttpError> {
        if self.closed || self.next_stream > MAX_STREAM_ID {
            return Err(HttpError::Closed);
        }
        if self.exchange.is_some() {
            return Err(HttpError::Busy);
        }
        request.validate()?;

        let block = self.encode_headers(request);
        if !self.preface_sent {
            let mut settings = [0; 6];
            settings[..2].copy_from_slice(&frame::SETTING_ENABLE_PUSH.to_be_bytes());
            output.extend_from_slice(PREFACE);
            frame::write(frame::SETTINGS, 0, 0, &settings, output);
            self.preface_sent = true;
        }

        let stream = self.next_stream;
        self.next_stream += 2;
        let mut kind = frame::HEADERS;
        let mut flags = if request.body().is_empty() {
            frame::END_STREAM
        } else {
            0
        };
        let mut fragments = block.chunks(self.max_send_frame).peekable();
        while let Some(fragment) = fragments.next() {
            if fragments.peek().is_none() {
                flags |= frame::END_HEADERS;
            }
            frame::write(kind, flags, stream, fragment, output);
            kind = frame::CONTINUATION;
            flags = 0;
        }

        self.exchange = Some(Exchange {
            stream,
            head: request.is_head(),
            window: self.initial_window,
            unsent: request.body().to_vec(),
            response: None,
        });
        self.send_body(output);
        Ok(())
    }
}

impl Decoder for Http2 {
    fn decode(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<Option<HttpResponse>, HttpError> {
        let mut buffer = mem::take(&mut self.buffer);
        buffer.extend_from_slice(input);
        match self.receive(&buffer, output) {
            Ok((used, response)) => {
                buffer.drain(..used);
                self.buffer = buffer;
                Ok(response)
            }
            Err(error) => {
                // The state may be inconsistent from here on, so give up on the connection.
                self.closed = true;
                self.exchange = None;
                if matches!(error, HttpError::Protocol(_)) {
                    let mut payload = [0; 8];
                    payload[4..].copy_from_slice(&frame::PROTOCOL_ERROR.to_be_bytes());
                    frame::write(frame::GOAWAY, 0, 0, &payload, output);
                }
                Err(error)
            }
        }
    }

    fn finish(&mut self) -> Result<HttpResponse, HttpError> {
        self.closed = true;
        self.exchange = None;
        Err(HttpError::UnexpectedEof)
    }
}

fn parse_head(fields: Vec<(String, String)>) -> Result<HttpResponse, HttpError> {
    let mut fields = fields.into_iter();
    let status = match fields.next() {
        Some((name, value)) if name == ":status" => parse_status(&value)?,
        _ => return Err(HttpError::Protocol("missing status code")),
    };
    let mut response = HttpResponse::new(HttpVersion::Http2, status, "");
    response.headers = fields.collect();
    if response
        .headers
        .iter()
        .any(|(name, _)| name.starts_with(':'))
    {
        return Err(HttpError::Protocol("invalid pseudo-header"));
    }
    Ok(response)
}

fn strip_padding<'a>(header: &FrameHeader, payload: &'a [u8]) -> Result<&'a [u8], HttpError> {
    if !header.has(frame::PADDED) {
        return Ok(payload);
    }
    payload
        .split_first()
        .and_then(|(&padding, rest)| rest.get(..rest.len().checked_sub(padding as usize)?))
        .ok_or(HttpError::Protocol("invalid padding"))
}

fn check_length(payload: &[u8], length: usize) -> Result<(), HttpError> {
    if payload.len() == length {
        Ok(())
    } else {
        Err(HttpError::Protocol("invalid frame size"))
    }
}

fn grow_window(window: i64, change: i64) -> Result<i64, HttpError> {
    match window + change {
        window if window <= MAX_WINDOW => Ok(window),
        _ => Err(HttpError::Protocol("window too large")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frames(mut bytes: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
        let mut frames = Vec::new();
        while let Some(header) = FrameHeader::parse(bytes) {
            let (frame, rest) = bytes.split_at(frame::HEADER_SIZE + header.length);
            let payload = frame[frame::HEADER_SIZE..].to_vec();
            frames.push((header.kind, header.flags, header.stream, payload));
            bytes = rest;
        }
        assert!(bytes.is_empty());
        frames
    }

    fn started(request: &HttpRequest) -> (Http2, Vec<u8>) {
        let mut codec = Http2::new("http");
        let mut output = Vec::new();
        codec.encode(request, &mut output).unwrap();
        assert!(output.starts_with(PREFACE));
        (codec, output.split_off(PREFACE.len()))
    }

    fn head(fields: &[(&str, &str)]) -> Vec<u8> {
        let mut block = Vec::new();
        for (name, value) in fields {
            hpack::encode_field(name, value, &mut block);
        }
        block
    }

    fn body_size(output: &[u8]) -> usize {
        let frames = frames(output);
        let data = frames.iter().filter(|f| f.0 == frame::DATA);
        data.map(|f| f.3.len()).sum()
    }

    #[test]
    fn encodes_a_request() {
        let mut request = HttpRequest::get("/a");
        request.set_header("Host", "x".to_string());
        request.set_header("Connection", "close".to_string());
        request.set_header("X-Test", "1".to_string());
        let (_, output) = started(&request);
        let frames = frames(&output);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].0, frame::SETTINGS);
        let (kind, flags, stream, block) = &frames[1];
        assert_eq!((*kind, *stream), (frame::HEADERS, 1));
        assert_eq!(*flags, frame::END_HEADERS | frame::END_STREAM);
        let fields = HpackDecoder::new().decode(block).unwrap();
        let expected = [
            (":method", "GET"),
            (":scheme", "http"),
            (":authority", "x"),
            (":path", "/a"),
            ("x-test", "1"),
        ];
        assert!(fields.iter().map(|(n, v)| (&**n, &**v)).eq(expected));
    }

    #[test]
    fn decodes_a_response_split_anywhere() {
        let block = head(&[(":status", "200"), ("server", "test")]);
        let mut input = Vec::new();
        frame::write(frame::SETTINGS, 0, 0, &[], &mut input);
        frame::write(frame::PING, 0, 0, b"12345678", &mut input);
        let interim = head(&[(":status", "103")]);
        frame::write(frame::HEADERS, frame::END_HEADERS, 1, &interim, &mut input);
        frame::write(frame::HEADERS, 0, 1, &block[..1], &mut input);
        frame::write(
            frame::CONTINUATION,
            frame::END_HEADERS,
            1,
            &block[1..],
            &mut input,
        );
        frame::write(frame::DATA, frame::PADDED, 1, b"\x02abc\0\0", &mut input);
        frame::write(frame::DATA, frame::END_STREAM, 1, b"def", &mut input);

        for size in 1..=input.len() {
            let (mut codec, _) = started(&HttpRequest::get("/"));
            let mut output = Vec::new();
            let mut responses = Vec::new();
            for chunk in input.chunks(size) {
                responses.extend(codec.decode(chunk, &mut output).unwrap());
            }
            assert_eq!(responses.len(), 1);
            assert_eq!(responses[0].status_code(), 200);
            assert_eq!(responses[0].body(), b"abcdef");
            assert_eq!(responses[0].headers().len(), 1);

            let replies: Vec<_> = frames(&output).iter().map(|f| (f.0, f.1, f.2)).collect();
            let expected = [
                (frame::SETTINGS, frame::ACK, 0),
                (frame::PING, frame::ACK, 0),
                (frame::WINDOW_UPDATE, 0, 0),
                (frame::WINDOW_UPDATE, 0, 1),
                (frame::WINDOW_UPDATE, 0, 0),
            ];
            assert_eq!(replies, expected);
        }
    }

    #[test]
    fn body_waits_for_the_window() {
        let mut request = HttpRequest::post("/");
        request.set_body(vec![1; 100_000]);
        let (mut codec, output) = started(&request);
        assert_eq!(body_size(&output), 65_535);

        let mut input = Vec::new();
        frame::write(frame::SETTINGS, 0, 0, &[0, 4, 0, 2, 0, 0], &mut input);
        let mut output = Vec::new();
        codec.decode(&input, &mut output).unwrap();
        assert_eq!(body_size(&output), 0);

        input.clear();
        let increment = 100_000u32.to_be_bytes();
        frame::write(frame::WINDOW_UPDATE, 0, 0, &increment, &mut input);
        output.clear();
        codec.decode(&input, &mut output).unwrap();
        assert_eq!(body_size(&output), 100_000 - 65_535);
        assert_eq!(frames(&output).last().unwrap().1, frame::END_STREAM);
    }

    #[test]
    fn rejects_other_protocols() {
        let (mut codec, _) = started(&HttpRequest::get("/"));
        let mut output = Vec::new();
        assert_eq!(
            codec.decode(b"HTTP/1.1 400 Bad Request\r\n", &mut output),
            Err(HttpError::Protocol("peer does not speak HTTP/2"))
        );
        assert_eq!(frames(&output)[0].0, frame::GOAWAY);
        assert_eq!(
            codec.encode(&HttpRequest::get("/"), &mut output),
            Err(HttpError::Closed)
        );
    }

    #[test]
    fn reports_a_reset() {
        let (mut codec, _) = started(&HttpRequest::get("/"));
        let mut input = Vec::new();
        frame::write(frame::SETTINGS, 0, 0, &[], &mut input);
        frame::write(frame::RST_STREAM, 0, 1, &7u32.to_be_bytes(), &mut input);
        assert_eq!(
            codec.decode(&input, &mut Vec::new()),
            Err(HttpError::Reset(7))
        );
    }
}
