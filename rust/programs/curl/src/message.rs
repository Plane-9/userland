use crate::codec::HttpError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVersion {
    Http1,
    Http11,
    Http2,
}

impl HttpVersion {
    pub fn as_str(&self) -> &'static str {
        match self {
            HttpVersion::Http1 => "HTTP/1.0",
            HttpVersion::Http11 => "HTTP/1.1",
            HttpVersion::Http2 => "HTTP/2",
        }
    }
}

pub struct HttpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpRequest {
    pub fn new(method: &str, path: &str) -> Self {
        Self {
            method: method.to_string(),
            path: path.to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    #[cfg(test)]
    pub fn get(path: &str) -> Self {
        Self::new("GET", path)
    }

    #[cfg(test)]
    pub fn post(path: &str) -> Self {
        Self::new("POST", path)
    }

    /// Adds a header. The ones that frame the body are ignored: the encoder writes its own.
    pub fn set_header(&mut self, key: &str, value: String) {
        self.headers.push((key.to_string(), value));
    }

    pub fn set_body(&mut self, body: Vec<u8>) {
        self.body = body;
    }

    pub fn method(&self) -> &str {
        &self.method
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Returns the length to announce, or `None` if none is needed.
    pub fn content_length(&self) -> Option<usize> {
        (self.method == "POST" || !self.body.is_empty()).then_some(self.body.len())
    }

    /// Returns whether this is a HEAD request, whose response has no body.
    pub fn is_head(&self) -> bool {
        self.method == "HEAD"
    }

    /// Checks that no field can inject bytes into the encoded request.
    pub fn validate(&self) -> Result<(), HttpError> {
        if !is_token(&self.method) {
            return Err(HttpError::InvalidRequest("method"));
        }
        if self.path.is_empty() || !self.path.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(HttpError::InvalidRequest("path"));
        }
        for (name, value) in &self.headers {
            if !is_token(name) {
                return Err(HttpError::InvalidRequest("header name"));
            }
            if value.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
                return Err(HttpError::InvalidRequest("header value"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct HttpResponse {
    version: HttpVersion,
    status_code: u16,
    reason_phrase: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl HttpResponse {
    pub fn new(version: HttpVersion, status_code: u16, reason_phrase: &str) -> Self {
        Self {
            version,
            status_code,
            reason_phrase: reason_phrase.to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    pub fn version(&self) -> HttpVersion {
        self.version
    }

    pub fn status_code(&self) -> u16 {
        self.status_code
    }

    /// Returns the reason phrase, which is empty in HTTP/2.
    pub fn reason_phrase(&self) -> &str {
        &self.reason_phrase
    }

    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub fn is_interim(&self) -> bool {
        (100..200).contains(&self.status_code)
    }

    /// Returns the `Content-Length`, which must be the same if repeated.
    pub fn content_length(&self) -> Result<Option<usize>, HttpError> {
        const INVALID: HttpError = HttpError::Protocol("invalid content-length");

        let mut length = None;
        for value in header_values(&self.headers, "content-length").flat_map(|v| v.split(',')) {
            let value = value.trim();
            if !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(INVALID);
            }
            let value = value.parse::<usize>().map_err(|_| INVALID)?;
            if length.is_some_and(|length| length != value) {
                return Err(INVALID);
            }
            length = Some(value);
        }
        Ok(length)
    }
}

/// Returns the values of the header `name`, ignoring case.
pub fn header_values<'a>(
    headers: &'a [(String, String)],
    name: &'a str,
) -> impl Iterator<Item = &'a str> {
    headers
        .iter()
        .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

pub fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

pub fn parse_status(code: &str) -> Result<u16, HttpError> {
    match code.parse::<u16>() {
        Ok(status) if code.len() == 3 && (100..1000).contains(&status) => Ok(status),
        _ => Err(HttpError::Protocol("invalid status code")),
    }
}
