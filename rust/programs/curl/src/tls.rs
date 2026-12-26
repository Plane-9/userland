use std::{
    fs::File,
    io::{self, Read, Write},
    sync::Arc,
};

use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned, crypto::ring, pki_types::ServerName,
};

/// Starts TLS over `stream`, verifying that the peer is `host`.
///
/// `protocols` are offered with ALPN, in order of preference.
pub fn connect<S: Read + Write>(
    mut stream: S,
    host: &str,
    protocols: &[&str],
) -> io::Result<StreamOwned<ClientConnection, S>> {
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[expect(deprecated, reason = "ring has no post-quantum algorithms")]
    let provider = ring::default_provider();
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = protocols.iter().map(|p| p.as_bytes().to_vec()).collect();

    let name = ServerName::try_from(host.to_string())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut tls = ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;
    while tls.is_handshaking() {
        tls.complete_io(&mut stream)?;
    }

    Ok(StreamOwned::new(tls, stream))
}

// Only used on targets that getrandom does not know, such as Plane 9.
getrandom::register_custom_getrandom!(fill_random);

fn fill_random(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    File::open("/dev/urandom")
        .and_then(|mut device| device.read_exact(buffer))
        .map_err(|_| getrandom::Error::UNEXPECTED)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Closed;

    impl Read for Closed {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl Write for Closed {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn handshake_reports_a_closed_connection() {
        for host in ["example.com", "127.0.0.1", "::1"] {
            let error = connect(Closed, host, &["h2"]).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{host}");
        }
    }

    #[test]
    fn rejects_an_invalid_name() {
        let error = connect(Closed, "a..b", &[]).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}
