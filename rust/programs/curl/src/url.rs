use std::{fmt, net::Ipv6Addr, str::FromStr};

/// An `http` or `https` URL. The scheme can be left out, and is then `http`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub scheme: Scheme,
    /// A name or an address, without the brackets of IPv6.
    pub host: String,
    pub port: u16,
    /// The path and the query, never empty.
    pub path: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum UrlError {
    UnsupportedScheme(String),
    Malformed(String),
}

impl fmt::Display for UrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UrlError::UnsupportedScheme(scheme) => {
                write!(f, "Protocol \"{scheme}\" not supported")
            }
            UrlError::Malformed(reason) => {
                write!(f, "URL rejected: {reason}")
            }
        }
    }
}

impl From<String> for UrlError {
    fn from(reason: String) -> Self {
        UrlError::Malformed(reason)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Scheme::Http => 80,
            Scheme::Https => 443,
        }
    }
}

impl Url {
    /// Returns the value of the `Host` header.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == self.scheme.default_port() {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// Returns whether credentials for one URL can be sent to the other.
    pub fn same_origin(&self, other: &Self) -> bool {
        self.scheme == other.scheme
            && self.host.eq_ignore_ascii_case(&other.host)
            && self.port == other.port
    }

    /// Resolves a `Location`, which may be relative to this URL.
    pub fn join(&self, location: &str) -> Result<Self, UrlError> {
        let location = escape(location.trim().split('#').next().unwrap_or(""));
        if let Some(scheme) = scheme_of(&location) {
            if !location[scheme.len()..].starts_with("://") {
                return Err(match scheme.to_ascii_lowercase().as_str() {
                    "http" | "https" => UrlError::Malformed(location),
                    _ => UrlError::UnsupportedScheme(scheme.to_string()),
                });
            }
            return location.parse();
        }
        if location.starts_with("//") {
            return format!("{}:{location}", self.scheme.as_str()).parse();
        }

        let base = self.path.split('?').next().unwrap_or("");
        let path = match location.chars().next() {
            None => self.path.clone(),
            Some('/') => normalize(&location),
            Some('?') => format!("{base}{location}"),
            Some(_) => {
                let directory = base.rfind('/').map_or("/", |end| &base[..=end]);
                normalize(&format!("{directory}{location}"))
            }
        };
        Ok(Self {
            path,
            ..self.clone()
        })
    }
}

impl FromStr for Url {
    type Err = UrlError;

    fn from_str(url: &str) -> Result<Self, UrlError> {
        let url = url.split('#').next().unwrap_or("");
        // A "://" after the host is part of the path or the query.
        let (scheme, rest) = match url.split_once("://") {
            Some((scheme, rest)) if !scheme.contains(['/', '?']) => {
                let scheme = match scheme.to_ascii_lowercase().as_str() {
                    "http" => Scheme::Http,
                    "https" => Scheme::Https,
                    _ => return Err(UrlError::UnsupportedScheme(scheme.to_string())),
                };
                (scheme, rest)
            }
            _ => (Scheme::Http, url),
        };

        let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        if authority.contains('@') {
            return Err("credentials are not supported".to_string().into());
        }
        let (host, port) = split_authority(authority)?;
        let port = match port {
            "" => scheme.default_port(),
            _ if !port.bytes().all(|b| b.is_ascii_digit()) => {
                return Err(format!("invalid port: {port}").into());
            }
            _ => port.parse().map_err(|_| format!("invalid port: {port}"))?,
        };

        Ok(Self {
            scheme,
            host: host.to_string(),
            port,
            path: normalize(path),
        })
    }
}

/// Returns the scheme of an absolute URL.
fn scheme_of(url: &str) -> Option<&str> {
    let (scheme, _) = url.split_once(':')?;
    let valid = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b));
    valid.then_some(scheme)
}

/// Escapes characters that are not valid in a URL, such as spaces.
fn escape(url: &str) -> String {
    let mut escaped = String::new();
    for byte in url.bytes() {
        if byte.is_ascii_graphic() {
            escaped.push(byte as char);
        } else {
            escaped.push_str(&format!("%{byte:02X}"));
        }
    }
    escaped
}

/// Makes `path` absolute and resolves its `.` and `..` segments, but not those of the query.
fn normalize(path: &str) -> String {
    let (path, query) = path.split_at(path.find('?').unwrap_or(path.len()));
    let mut segments = Vec::new();
    let mut parts = path.strip_prefix('/').unwrap_or(path).split('/').peekable();
    while let Some(part) = parts.next() {
        let last = parts.peek().is_none();
        match part {
            "." => {}
            ".." => {
                segments.pop();
            }
            _ => {
                segments.push(part);
                continue;
            }
        }
        if last {
            segments.push("");
        }
    }
    format!("/{}{query}", segments.join("/"))
}

/// Splits `host[:port]`, where the port may be empty.
fn split_authority(authority: &str) -> Result<(&str, &str), String> {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest
            .split_once(']')
            .filter(|(host, _)| host.parse::<Ipv6Addr>().is_ok())
            .and_then(|(host, port)| match port {
                "" => Some((host, "")),
                _ => Some((host, port.strip_prefix(':')?)),
            })
            .ok_or_else(|| format!("invalid host: {authority}"));
    }

    let (host, port) = authority.split_once(':').unwrap_or((authority, ""));
    if host.is_empty() {
        return Err("missing host".to_string());
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
    {
        return Err(format!("invalid host: {host}"));
    }
    Ok((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_urls() {
        use Scheme::{Http, Https};
        for (url, scheme, host, port, path, authority) in [
            ("example.com", Http, "example.com", 80, "/", "example.com"),
            ("HTTP://a.b/c?d#e", Http, "a.b", 80, "/c?d", "a.b"),
            ("https://a.b", Https, "a.b", 443, "/", "a.b"),
            ("https://a.b:80/", Https, "a.b", 80, "/", "a.b:80"),
            (
                "localhost:8080/x",
                Http,
                "localhost",
                8080,
                "/x",
                "localhost:8080",
            ),
            ("a.b?u=http://c/d", Http, "a.b", 80, "/?u=http://c/d", "a.b"),
            ("a.b:/", Http, "a.b", 80, "/", "a.b"),
            ("a.b#x", Http, "a.b", 80, "/", "a.b"),
            ("[::1]", Http, "::1", 80, "/", "[::1]"),
            ("http://[::1]:81/x", Http, "::1", 81, "/x", "[::1]:81"),
        ] {
            let parsed: Url = url.parse().unwrap();
            assert_eq!(parsed.authority(), authority, "{url}");
            let expected = Url {
                scheme,
                host: host.to_string(),
                port,
                path: path.to_string(),
            };
            assert_eq!(parsed, expected, "{url}");
        }
    }

    #[test]
    fn joins_locations() {
        let base: Url = "https://a.b:81/c/d?e".parse().unwrap();
        for (location, expected) in [
            ("http://x.y/z", "http://x.y/z"),
            ("HTTPS://x.y", "https://x.y/"),
            ("//x.y/z", "https://x.y/z"),
            ("/z?q=../r", "https://a.b:81/z?q=../r"),
            ("z", "https://a.b:81/c/z"),
            ("../z/./", "https://a.b:81/z/"),
            ("../../..", "https://a.b:81/"),
            ("?q", "https://a.b:81/c/d?q"),
            ("", "https://a.b:81/c/d?e"),
            ("#f", "https://a.b:81/c/d?e"),
            ("z?u=http://x", "https://a.b:81/c/z?u=http://x"),
            ("/a b/\u{e9}", "https://a.b:81/a%20b/%C3%A9"),
        ] {
            let expected: Url = expected.parse().unwrap();
            assert_eq!(base.join(location).unwrap(), expected, "{location}");
        }
        for location in ["ftp://x.y", "mailto:x", "http:/x", "http://"] {
            assert!(base.join(location).is_err(), "{location}");
        }
    }

    #[test]
    fn rejects_bad_urls() {
        for url in [
            "",
            "http://",
            "/path",
            ":80",
            "ftp://a.b",
            "user:pass@a.b",
            "a.b:x",
            "a.b:+80",
            "a.b:65536",
            "a b",
            "::1",
            "[::1",
            "[::1]80",
            "[a.b]",
        ] {
            assert!(url.parse::<Url>().is_err(), "{url}");
        }
    }
}
