use clap::Parser;

use crate::message::is_token;

/// A subset of the options of curl, with the same names and meaning.
#[derive(Debug, Parser)]
#[command(
    name = "curl",
    version,
    about = "Transfer a URL",
    args_override_self = true
)]
pub struct Cli {
    /// Request method to use
    #[arg(short = 'X', long, value_name = "method")]
    pub request: Option<String>,

    /// Pass a custom header: "Name: value", "Name;" if empty, "Name:" to remove a default one
    #[arg(short = 'H', long = "header", value_name = "header", value_parser = parse_header)]
    pub headers: Vec<Header>,

    /// Send data in a POST request, from a file if it starts with @
    #[arg(short, long, value_name = "data", allow_hyphen_values = true)]
    pub data: Vec<String>,

    /// Show the response headers only
    #[arg(short = 'I', long, conflicts_with = "data")]
    pub head: bool,

    /// Show the response headers in the output
    #[arg(short = 'i', long, alias = "show-headers")]
    pub include: bool,

    /// Follow redirects
    #[arg(short = 'L', long)]
    pub location: bool,

    /// Maximum number of redirects allowed, -1 for no limit
    #[arg(
        long,
        value_name = "num",
        default_value_t = 50,
        allow_negative_numbers = true,
        value_parser = clap::value_parser!(i32).range(-1..)
    )]
    pub max_redirs: i32,

    /// Do not switch to GET after a 301
    #[arg(long)]
    pub post301: bool,

    /// Do not switch to GET after a 302
    #[arg(long)]
    pub post302: bool,

    /// Do not switch to GET after a 303
    #[arg(long)]
    pub post303: bool,

    /// Write to a file instead of stdout
    #[arg(short, long, value_name = "file")]
    pub output: Option<String>,

    /// Fail with no body on HTTP errors
    #[arg(short, long)]
    pub fail: bool,

    /// Do not show errors
    #[arg(short, long)]
    pub silent: bool,

    /// Show errors even with --silent
    #[arg(short = 'S', long)]
    pub show_error: bool,

    /// Send a User-Agent to the server
    #[arg(short = 'A', long, value_name = "name")]
    pub user_agent: Option<String>,

    /// Use HTTP/1.0
    #[arg(short = '0', long = "http1.0", overrides_with_all = ["http11", "http2", "prior_knowledge"])]
    pub http10: bool,

    /// Use HTTP/1.1
    #[arg(long = "http1.1", overrides_with_all = ["http10", "http2", "prior_knowledge"])]
    pub http11: bool,

    /// Use HTTP/2 if the server supports it, the default with https
    #[arg(long, overrides_with_all = ["http10", "http11", "prior_knowledge"])]
    pub http2: bool,

    /// Use HTTP/2 without negotiating it
    #[arg(long = "http2-prior-knowledge", overrides_with_all = ["http10", "http11", "http2"])]
    pub prior_knowledge: bool,

    /// URL to transfer, http:// if it has no scheme
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    /// `None` removes the default header.
    pub value: Option<String>,
}

fn parse_header(header: &str) -> Result<Header, String> {
    let (name, value) = match header.split_once(':') {
        Some((name, value)) => (name, Some(value.trim()).filter(|value| !value.is_empty())),
        None => (header.strip_suffix(';').unwrap_or(""), Some("")),
    };
    if !is_token(name) {
        return Err("expected \"Name: value\"".to_string());
    }
    Ok(Header {
        name: name.to_string(),
        value: value.map(str::to_string),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_like_curl() {
        let cli = Cli::parse_from([
            "curl",
            "-sSLL",
            "-XPUT",
            "-d",
            "-a",
            "-dx",
            "-0",
            "--http1.1",
            "--max-redirs",
            "-1",
            "a.b",
        ]);
        assert!(cli.silent && cli.show_error && cli.location);
        assert_eq!(cli.request.as_deref(), Some("PUT"));
        assert_eq!(cli.data, ["-a", "x"]);
        assert!(cli.http11 && !cli.http10);
        assert_eq!(cli.max_redirs, -1);
        assert!(Cli::try_parse_from(["curl", "-I", "-d", "x", "a.b"]).is_err());
    }

    #[test]
    fn parses_headers() {
        let value = |header| parse_header(header).map(|header| header.value);
        assert_eq!(value("A: b:c "), Ok(Some("b:c".to_string())));
        assert_eq!(value("A:"), Ok(None));
        assert_eq!(value("A;"), Ok(Some(String::new())));
        assert!(value("A").is_err());
        assert!(value("A b: c").is_err());
    }
}
