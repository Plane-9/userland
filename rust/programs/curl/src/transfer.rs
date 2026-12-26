use std::{
    fs,
    io::{self, Read},
    net::{TcpStream, ToSocketAddrs},
};

use crate::{
    cli::Cli,
    codec::Codec,
    connection::Connection,
    error::Error,
    http1::Http1,
    http2::Http2,
    message::{HttpRequest, HttpResponse, header_values},
    tls,
    url::{Scheme, Url},
};

const USER_AGENT: &str = concat!("curl/", env!("CARGO_PKG_VERSION"));

/// Runs the transfer and appends what to show to `output`, even on failure.
pub fn run(cli: &Cli, output: &mut Vec<u8>) -> Result<(), Error> {
    let body = read_data(&cli.data)?;
    follow(cli, body, output, |url, request| fetch(cli, url, request))
}

fn follow(
    cli: &Cli,
    mut body: Option<Vec<u8>>,
    output: &mut Vec<u8>,
    mut fetch: impl FnMut(&Url, &HttpRequest) -> Result<HttpResponse, Error>,
) -> Result<(), Error> {
    let first: Url = cli.url.parse()?;
    let mut url = first.clone();
    let mut redirects = 0;
    loop {
        let request = build_request(cli, &url, body.as_deref(), &first);
        let response = fetch(&url, &request)?;
        let status = response.status_code();
        if cli.include || cli.head {
            write_head(&response, output);
        }
        if cli.fail && status >= 400 {
            return Err(Error::new(
                Error::HTTP_RETURNED,
                format!("The requested URL returned error: {status}"),
            ));
        }

        let Some(location) = redirect_target(&response).filter(|_| cli.location) else {
            if !cli.head {
                output.extend_from_slice(response.body());
            }
            return Ok(());
        };
        if cli.max_redirs >= 0 && redirects == cli.max_redirs {
            return Err(Error::new(
                Error::TOO_MANY_REDIRECTS,
                format!("Maximum ({redirects}) redirects followed"),
            ));
        }
        redirects += 1;
        url = url.join(location)?;
        // 307, 308 and the rest repeat the request as it was.
        let keep_body = match status {
            301 => cli.post301,
            302 => cli.post302,
            303 => cli.post303,
            _ => true,
        };
        if !keep_body {
            body = None;
        }
    }
}

/// Returns the target of a redirect, if it has one.
fn redirect_target(response: &HttpResponse) -> Option<&str> {
    if !(300..400).contains(&response.status_code()) {
        return None;
    }
    header_values(response.headers(), "location")
        .next()
        .filter(|location| !location.is_empty())
}

fn build_request(cli: &Cli, url: &Url, body: Option<&[u8]>, first: &Url) -> HttpRequest {
    // Like curl, -X applies to every request, even after a redirect that drops the body.
    let method = match &cli.request {
        Some(method) => method,
        None if cli.head => "HEAD",
        None if body.is_some() => "POST",
        None => "GET",
    };
    let mut request = HttpRequest::new(method, &url.path);

    // Do not leak these headers to another site.
    let custom: Vec<_> = cli
        .headers
        .iter()
        .filter(|header| match header.name.to_ascii_lowercase().as_str() {
            "host" => url.host.eq_ignore_ascii_case(&first.host),
            "authorization" | "cookie" => url.same_origin(first),
            _ => true,
        })
        .collect();

    let user_agent = cli.user_agent.as_deref().unwrap_or(USER_AGENT);
    let defaults = [
        ("Host", Some(url.authority())),
        (
            "User-Agent",
            Some(user_agent.to_string()).filter(|name| !name.is_empty()),
        ),
        ("Accept", Some("*/*".to_string())),
        ("Connection", Some("close".to_string())),
        (
            "Content-Type",
            body.map(|_| "application/x-www-form-urlencoded".to_string()),
        ),
    ];
    for (name, value) in defaults {
        if let Some(value) = value
            && !custom.iter().any(|h| h.name.eq_ignore_ascii_case(name))
        {
            request.set_header(name, value);
        }
    }
    for header in custom {
        if let Some(value) = &header.value {
            request.set_header(&header.name, value.clone());
        }
    }
    request.set_body(body.unwrap_or_default().to_vec());
    request
}

fn write_head(response: &HttpResponse, output: &mut Vec<u8>) {
    let mut head = format!(
        "{} {} {}\r\n",
        response.version().as_str(),
        response.status_code(),
        response.reason_phrase()
    );
    for (name, value) in response.headers() {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    output.extend_from_slice(head.as_bytes());
}

/// Joins the values of `--data`, or returns `None` if there are none.
fn read_data(data: &[String]) -> Result<Option<Vec<u8>>, Error> {
    let mut parts = Vec::new();
    for value in data {
        let Some(path) = value.strip_prefix('@') else {
            parts.push(value.clone().into_bytes());
            continue;
        };
        let mut content = Vec::new();
        let read = if path == "-" {
            io::stdin().read_to_end(&mut content).map(|_| ())
        } else {
            fs::read(path).map(|bytes| content = bytes)
        };
        read.map_err(|e| Error::new(Error::READ, format!("Failed to open {path}: {e}")))?;
        content.retain(|b| !matches!(b, b'\r' | b'\n' | 0));
        parts.push(content);
    }
    Ok((!parts.is_empty()).then(|| parts.join(&b'&')))
}

fn fetch(cli: &Cli, url: &Url, request: &HttpRequest) -> Result<HttpResponse, Error> {
    let stream = connect(url)?;
    let http1 = || -> Box<dyn Codec> {
        Box::new(if cli.http10 {
            Http1::v1_0()
        } else {
            Http1::v1_1()
        })
    };
    let http2 = || Box::new(Http2::new(url.scheme.as_str()));

    let response = match url.scheme {
        Scheme::Http => {
            let codec = if cli.prior_knowledge {
                http2()
            } else {
                http1()
            };
            Connection::new(stream, codec).send_and_receive(request)
        }
        Scheme::Https => {
            let protocols: &[&str] = if cli.http10 {
                &[]
            } else if cli.http11 {
                &["http/1.1"]
            } else if cli.prior_knowledge {
                &["h2"]
            } else {
                &["h2", "http/1.1"]
            };
            let stream = tls::connect(stream, &url.host, protocols).map_err(Error::tls)?;
            let codec = if stream.conn.alpn_protocol() == Some(b"h2") {
                http2()
            } else if cli.prior_knowledge {
                return Err(Error::new(
                    Error::HTTP2,
                    "The server does not support HTTP/2",
                ));
            } else {
                http1()
            };
            Connection::new(stream, codec).send_and_receive(request)
        }
    };
    response.map_err(Error::exchange)
}

fn connect(url: &Url) -> Result<TcpStream, Error> {
    let (host, port) = (url.host.as_str(), url.port);
    let addresses: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|_| Error::new(Error::RESOLVE, format!("Could not resolve host: {host}")))?
        .collect();
    TcpStream::connect(addresses.as_slice()).map_err(|e| {
        Error::new(
            Error::CONNECT,
            format!("Failed to connect to {host} port {port}: {e}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::message::HttpVersion;

    /// Runs `args` against a server that answers with each `(status, location)` in turn.
    fn run(args: &str, replies: &[(u16, &str)]) -> (Vec<String>, String, Result<(), u8>) {
        let cli = Cli::parse_from(["curl"].into_iter().chain(args.split(' ')));
        let body = read_data(&cli.data).unwrap();
        let (mut seen, mut output) = (Vec::new(), Vec::new());
        let mut replies = replies.iter();
        let result = follow(&cli, body, &mut output, |url, request| {
            let auth = header_values(request.headers(), "authorization").count();
            seen.push(format!(
                "{} {}{} {}{}",
                request.method(),
                url.authority(),
                request.path(),
                String::from_utf8_lossy(request.body()),
                if auth > 0 { "+auth" } else { "" },
            ));
            let &(status, location) = replies.next().unwrap();
            let mut response = HttpResponse::new(HttpVersion::Http11, status, "R");
            if !location.is_empty() {
                response
                    .headers
                    .push(("Location".to_string(), location.to_string()));
            }
            response.body = format!("body{status}").into_bytes();
            Ok(response)
        });
        let output = String::from_utf8(output).unwrap();
        (seen, output, result.map_err(|e| e.code))
    }

    #[test]
    fn redirects_need_location() {
        let (seen, output, _) = run("a.b", &[(302, "/x")]);
        assert_eq!((seen.len(), output.as_str()), (1, "body302"));
    }

    #[test]
    fn redirects_choose_the_method() {
        for (status, args, expected) in [
            (301, "-L -d x a.b", "GET a.b/n "),
            (302, "-L -d x a.b", "GET a.b/n "),
            (303, "-L -d x a.b", "GET a.b/n "),
            (307, "-L -d x a.b", "POST a.b/n x"),
            (308, "-L -d x a.b", "POST a.b/n x"),
            (300, "-L -d x a.b", "POST a.b/n x"),
            (301, "-L --post301 -d x a.b", "POST a.b/n x"),
            (302, "-L --post302 -d x a.b", "POST a.b/n x"),
            (303, "-L --post303 -d x a.b", "POST a.b/n x"),
            (303, "-L -X PUT -d x a.b", "PUT a.b/n "),
            (303, "-L -I a.b", "HEAD a.b/n "),
        ] {
            let (seen, ..) = run(args, &[(status, "/n"), (200, "")]);
            assert_eq!(seen[1], expected, "{status} {args}");
        }
    }

    #[test]
    fn follows_only_what_has_a_location() {
        for status in [300, 304] {
            let (seen, output, result) = run("-L a.b", &[(status, "")]);
            assert_eq!((seen.len(), result), (1, Ok(())), "{status}");
            assert_eq!(output, format!("body{status}"));
        }
    }

    #[test]
    fn limits_redirects() {
        let loops = [(302, "/"); 60];
        for (args, requests) in [("-L a.b", 51), ("-L --max-redirs 0 a.b", 1)] {
            let (seen, _, result) = run(args, &loops);
            assert_eq!((seen.len(), result), (requests, Err(47)), "{args}");
        }
    }

    #[test]
    fn credentials_stay_on_their_origin() {
        let (seen, ..) = run(
            "-L -HAuthorization:x a.b",
            &[
                (302, "/1"),
                (302, "//c.d/2"),
                (302, "http://a.b/3"),
                (200, ""),
            ],
        );
        let auth: Vec<_> = seen.iter().map(|r| r.ends_with("+auth")).collect();
        assert_eq!(auth, [true, true, false, true]);
    }

    #[test]
    fn output_matches_the_options() {
        let replies = [(302, "/n"), (200, "")];
        let head = "HTTP/1.1 302 R\r\nLocation: /n\r\n\r\nHTTP/1.1 200 R\r\n\r\n";
        assert_eq!(run("-L a.b", &replies).1, "body200");
        assert_eq!(run("-iL a.b", &replies).1, format!("{head}body200"));
        assert_eq!(run("-IL a.b", &replies).1, head);
        let (_, output, result) = run("-f a.b", &[(404, "")]);
        assert_eq!((output.as_str(), result), ("", Err(22)));
        assert_eq!(run("-fi a.b", &[(404, "")]).1, "HTTP/1.1 404 R\r\n\r\n");
    }

    #[test]
    fn rejects_other_protocols() {
        assert_eq!(run("-L a.b", &[(302, "ftp://c.d/")]).2, Err(1));
        assert_eq!(run("ftp://a.b", &[]).2, Err(1));
        assert_eq!(run("a.b:x", &[]).2, Err(3));
    }
}
