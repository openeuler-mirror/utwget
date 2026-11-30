//! Shared in-process FTPS server fixture for integration tests.
//!
//! Extracted from ftps_e2e.rs (arch item 3 verification) so both the
//! direct-FTPS test and the FTPS-over-HTTP-CONNECT-proxy test drive the
//! exact same proven server implementation.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection};

pub const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIDJTCCAg2gAwIBAgIUBk5UAvsqUTzldpIFzJmHAxo8mH8wDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDkxMTAyMTIzNFoXDTI2MTAx
MTAyMTIzNFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAu8uTiJfChSITEMTxpZkfK/WKC1qM+MOB+UfjXtykpqUv
34ve5dXYr76GNqFXE48QWnvolBXM2OotqA9VAN9T92duiwDTrXLwNYVdbdTzhjBH
q8i2BTINW/RfEf5CgY4K5WY/yQ1V/bdJSUKvkCPRp/JQmRuaCOi+bu5SZtD4c4ij
8mXRvlK8r+yPlEyFIxUBCDJE757TW4bza8IiioFQo98VONoiVV6LP8A+zHmL7FkY
4/7XN87QxgtpF3iexMGophq3Ufjc10oMon/SpPcFpHPAsn+m6OEFJ5mQ1N6g60Yx
E7dySH7mrEI8Iz/XBcaBbiTbYOb8+MB6QGnAduGwkwIDAQABo28wbTAdBgNVHQ4E
FgQUr5ZDqK0lq8pie86PrDr84a8AEwEwHwYDVR0jBBgwFoAUr5ZDqK0lq8pie86P
rDr84a8AEwEwDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SH
BH8AAAEwDQYJKoZIhvcNAQELBQADggEBAEPq+6hBj6wbZ8qijKHviG3WP80NxVo5
bDj0NRozqGsggNgBSXqBcEht/t4nhfjrjYoD3FzdwJnt6ibdpVttPwHBWQYZB6Si
EdgYdBvuXa9TGsoF0whxGewZPDGGKCITRQ6lPm+3rfmtn41J3JL/Yz8g4+fEoUe6
1rKZeCMmL21iiX3MxpmvRZptRJlErlXhLGDwmF3C+EvpVsOHxoYLHcnzxYD3y4ph
iYcrcFKK2P2U7Owdz0Ify5MSlsxxGi22lF+9Bm2iqkClzf6qVmjCHZO4glRSsqw6
1OKaW1+TxLdwSKtKXHu7vlsFqofT93a/XPrHV4/r4pp/JbKA7B/GZ4M=
-----END CERTIFICATE-----";

pub const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEwAIBADANBgkqhkiG9w0BAQEFAASCBKowggSmAgEAAoIBAQC7y5OIl8KFIhMQ
xPGlmR8r9YoLWoz4w4H5R+Ne3KSmpS/fi97l1divvoY2oVcTjxBae+iUFczY6i2o
D1UA31P3Z26LANOtcvA1hV1t1POGMEeryLYFMg1b9F8R/kKBjgrlZj/JDVX9t0lJ
Qq+QI9Gn8lCZG5oI6L5u7lJm0PhziKPyZdG+Uryv7I+UTIUjFQEIMkTvntNbhvNr
wiKKgVCj3xU42iJVXos/wD7MeYvsWRjj/tc3ztDGC2kXeJ7EwaimGrdR+NzXSgyi
f9Kk9wWkc8Cyf6bo4QUnmZDU3qDrRjETt3JIfuasQjwjP9cFxoFuJNtg5vz4wHpA
acB24bCTAgMBAAECggEBAKvIa9td3x0Db2c+kEFH0SDYCX+bRCrmREVwQgdrU93w
attVSf75363bXVApw8praq0qfTTAwFKH3F3IMJyMrXU5kv/qMLeP1TVQGoe2bVEJ
ZvY3snEMOPYtkq2V5OY3tbXkE2LpJQjiGVK/gnMaoNS9LobvnbaamGBG9u+AJlUf
TiKPhUKPYAjC7fAW9sIG6tpboMjsqZu1Wp3KPbz5E4EE20vP9Y3hWQqeyCHRpaUh
fJ3UxZqRq3+Lzgkn0eWoKbHBTDSbR6dmSQwhLhGe76W+Qxs9MGBv2BkSwvKHGjq7
JPKRhG87jNInVmY96wb4LNGeHuxPOshspllQrFyS0xkCgYEA5kNAJ+GATM8xJE/R
w/EYUmXS4+msLWJunEhIErx2QCk9OslNBzLRubh/W4Iu0ugBOggZUUnpVNoNRh5W
8iy2xfE1SQzodVF8xxayOC9axdmHIUCgJam8uhvA2fq+YJZrSLA7ndjTFQzpupG4
4SqinTIgWsGSDYkYW2f5u1JykwcCgYEA0MkosjpN/KooalP0mpz436J+jkpQOa9t
qNZX0fucwrU+qm40eFxI7xQ0MpUwhtigrh//YvD4STCW52t3Dvzw2jNW+DR9Ljd2
qNvOYTRB+Vaiz7fnmC4DPjf59EQnKEtwAJTAnaHeWnGqaqW2Jng0ghdSvHkYStxD
/dYSXYYKFxUCgYEAzk3mx1SVPTxNzTjuul3i6sBsSONt7mPIsqFYYeEVGbtZLrh5
GUABBCM3iGeFSFWx86qZ9GkCc5HCXtaEFArX31WT5lV4WNSftUiyeQCElcul9LcQ
RW5kt2JyUVsFA0kB6mhroatIxA2DxDMXsDYg6DKnJmlUUGhKuGraJ2lhWjUCgYEA
jasBDzZatofrFoLTJZo/kNdckkZAe3Par8aJHnVhYAjFdbWDquvLnVYTOQNcQxN4
q84QZ11ky5zJuEuGJMhi0VwmthI/on2F6XwEZJal8X7kyJdb8Tm/f5dR5nncLA5L
+Ej3Db7I9ovL+8NnfmDwGBmlTTfJ0Pn2tKVuHsGV1SUCgYEAux1JXKoid7F6DD6x
8LIThhfUd8NbNRmHwNUiToIfEEVzcvuLp/iiFJUruTSaK325111iBAB+ReuiPx+T
kTl36sx/DckqIn8xYE5dBZfFCR8Z2PwvhHWeXTjrPbaJP3k29W3WFxQXE5V8lKsi
uEX4V/S2UJouT/LH5CMC1w7PZ8g=
-----END PRIVATE KEY-----";

/// The crypto provider must be pinned explicitly: the dependency closure
/// enables both `ring` and `aws-lc-rs`, which makes rustls' process-default
/// provider ambiguous (ClientConfig::builder* would panic).
pub fn server_tls_config() -> Arc<ServerConfig> {
    let certs: Vec<CertificateDer<'static>> =
        vec![CertificateDer::from_pem_slice(CERT_PEM.as_bytes()).expect("parse cert pem")];
    let key = PrivateKeyDer::from_pem_slice(KEY_PEM.as_bytes()).expect("parse key pem");
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server cert/key")
        .into()
}

/// Drive the TLS handshake as the server side (blocking, with a step guard).
pub fn tls_accept(
    stream: &mut TcpStream,
    cfg: Arc<ServerConfig>,
) -> std::io::Result<ServerConnection> {
    let mut conn = ServerConnection::new(cfg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut steps = 0usize;
    while conn.is_handshaking() {
        steps += 1;
        if steps > 100 {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "handshake stuck"));
        }
        if conn.wants_write() {
            conn.write_tls(stream)?;
            continue;
        }
        if conn.wants_read() {
            if conn.read_tls(stream)? == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof"));
            }
            conn.process_new_packets()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        }
    }
    Ok(conn)
}

/// Line-oriented helper over a completed server-side TLS connection.
pub struct TlsLines<'a> {
    pub conn: ServerConnection,
    pub stream: &'a mut TcpStream,
    pub buf: Vec<u8>,
}

impl<'a> TlsLines<'a> {
    pub fn new(conn: ServerConnection, stream: &'a mut TcpStream) -> Self {
        TlsLines {
            conn,
            stream,
            buf: Vec::new(),
        }
    }

    pub fn read_line(&mut self) -> std::io::Result<String> {
        loop {
            if let Some(pos) = self.buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=pos).collect();
                return Ok(String::from_utf8_lossy(&line)
                    .trim_end_matches(['\r', '\n'])
                    .to_string());
            }
            if self.conn.wants_write() {
                self.conn.write_tls(self.stream)?;
            }
            // Process records already buffered from a previous read_tls
            // before blocking on the socket (same segment coalescing).
            self.conn
                .process_new_packets()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            // Drain plaintext; rustls signals "buffer drained, still alive"
            // as Err(WouldBlock), which must end the drain loop.
            {
                let mut reader = self.conn.reader();
                let mut tmp = [0u8; 4096];
                loop {
                    match reader.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                || e.kind() == std::io::ErrorKind::UnexpectedEof =>
                        {
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            // Loop back: the drain may have produced a complete line. Only
            // block on the socket when no line is available yet.
            if self.buf.iter().any(|b| *b == b'\n') {
                continue;
            }
            // Pull more ciphertext (blocks until data or EOF).
            if self.conn.read_tls(self.stream)? == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "eof",
                ));
            }
        }
    }

    pub fn send(&mut self, text: &str) -> std::io::Result<()> {
        self.conn.writer().write_all(text.as_bytes())?;
        while self.conn.wants_write() {
            self.conn.write_tls(self.stream)?;
        }
        Ok(())
    }
}

/// Spawn an explicit-mode (AUTH TLS) FTPS server serving `root`, plus the
/// HTTP CONNECT proxy that fronts it (arch item 3 verification). Returns
/// (proxy_port, ftps_port, seen_connect_targets).
///
/// The proxy logs every CONNECT target so tests can assert the client
/// actually tunneled.
pub fn spawn_ftps_behind_proxy(
    root: PathBuf,
    done: Arc<std::sync::atomic::AtomicBool>,
) -> (u16, u16, Arc<Mutex<Vec<String>>>) {
    use std::sync::atomic::AtomicBool;

    // ---- FTPS control server ----
    let ftps_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ftps");
    let ftps_port = ftps_listener.local_addr().unwrap().port();
    let done_ftps = done.clone();
    std::thread::spawn(move || {
        for stream in ftps_listener.incoming().flatten() {
            let cfg = server_tls_config();
            let root = root.clone();
            let done = done_ftps.clone();
            std::thread::spawn(move || {
                let _ = handle_ftps(stream, cfg, root, done);
            });
        }
    });

    // ---- HTTP CONNECT proxy ----
    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let proxy_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind proxy");
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let seen_proxy = seen.clone();
    std::thread::spawn(move || {

        for stream in proxy_listener.incoming().flatten() {

            let seen = seen_proxy.clone();
            std::thread::spawn(move || {
                let mut stream = stream;
                // Read the CONNECT request byte-exactly (never over-read).
                let mut buf = Vec::new();
                let mut one = [0u8; 1];
                loop {
                    match stream.read(&mut one) {
                        Ok(0) => return,
                        Ok(_) => {
                            buf.push(one[0]);
                            if buf.ends_with(b"\r\n\r\n") {
                                break;
                            }
                            if buf.len() > 16 * 1024 {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
                let text = String::from_utf8_lossy(&buf);
                let target = text
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_string();
                seen.lock().unwrap().push(target.clone());
                let Some((host, port_str)) = target.rsplit_once(':') else {
                    return;
                };
                let Ok(port) = port_str.parse::<u16>() else {
                    return;
                };
                let Ok(target_stream) = std::net::TcpStream::connect((host, port)) else {
                    return;
                };
                let _ = stream
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n");
                // Blind splice both directions (two relay threads). The
                // original `stream` must NOT be moved into one thread — the
                // outer loop keeps using it for the next connection — so
                // clones carry the traffic and the originals drop here.
                let mut a = stream.try_clone().unwrap();
                let mut a2 = stream.try_clone().unwrap();
                let mut b = target_stream.try_clone().unwrap();
                let mut b2 = target_stream.try_clone().unwrap();
                let ab = std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = a.read(&mut buf) {
                        if n == 0 || b.write_all(&buf[..n]).is_err() {
                            return;
                        }
                    }
                });
                let ba = std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let mut total = 0usize;
                    loop {
                        match b2.read(&mut buf) {
                            Ok(0) => {

                                return;
                            }
                            Ok(n) => {
                                total += n;

                                if a2.write_all(&buf[..n]).is_err() {

                                    return;
                                }
                            }
                            Err(e) => {

                                return;
                            }
                        }
                    }
                });
                let _ = ab.join();
                let _ = ba.join();
            });
        }
    });

    (proxy_port, ftps_port, seen)
}

/// One explicit-mode FTPS control connection: plaintext welcome + AUTH TLS,
/// then TLS-wrapped commands. The data connection is PLAIN (PROT C).
fn handle_ftps(
    stream: TcpStream,
    cfg: Arc<ServerConfig>,
    root: PathBuf,
    done: Arc<AtomicBool>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    let mut stream = stream;

    // Phase 1: plaintext welcome + AUTH TLS. Read BYTE-BY-BYTE — a BufReader
    // here would swallow the TLS ClientHello that immediately follows.
    stream.write_all(b"220 ftps fixture ready\r\n")?;
    let mut line = Vec::new();
    let mut one = [0u8; 1];
    loop {
        match stream.read(&mut one) {
            Ok(0) => return Ok(()),
            Ok(_) => {
                line.push(one[0]);
                if line.ends_with(b"\r\n") {
                    break;
                }
            }
            Err(e) => return Err(e),
        }
    }
    if !String::from_utf8_lossy(&line)
        .to_ascii_uppercase()
        .starts_with("AUTH TLS")
    {
        let _ = stream.write_all(b"502 expected AUTH TLS\r\n");
        return Ok(());
    }
    stream.write_all(b"234 proceed with TLS\r\n")?;

    // Phase 2: TLS handshake + command channel.
    let tls_conn = tls_accept(&mut stream, cfg)?;
    let mut lines = TlsLines::new(tls_conn, &mut stream);
    let mut cwd = root.clone();
    let mut data_listener: Option<std::net::TcpListener> = None;
    loop {
        let line = lines.read_line()?;

        let (cmd, arg) = match line.split_once(' ') {
            Some((c, a)) => (c.to_ascii_uppercase(), a.to_string()),
            None => (line.to_ascii_uppercase(), String::new()),
        };
        match cmd.as_str() {
            "USER" => lines.send("331 need password\r\n")?,
            "PASS" => lines.send("230 logged in\r\n")?,
            "PBSZ" => lines.send("200 PBSZ=0\r\n")?,
            "PROT" => lines.send("200 PROT accepted\r\n")?,
            "TYPE" => lines.send("200 type set\r\n")?,
            "SYST" => lines.send("215 UNIX Type: L8\r\n")?,
            "CWD" => {
                let target = root.join(arg.trim_start_matches('/'));
                if target.is_dir() {
                    cwd = target;
                    lines.send("250 directory changed\r\n")?;
                } else {
                    lines.send("550 no such directory\r\n")?;
                }
            }
            "PASV" => {

                match std::net::TcpListener::bind("127.0.0.1:0") {
                    Ok(l) => {
                        let port = l.local_addr().unwrap().port();
                        let reply = format!(
                            "227 Entering Passive Mode (127,0,0,1,{},{}))",
                            port / 256,
                            port % 256
                        );

                        lines.send(&reply)?;

                        data_listener = Some(l);
                    }
                    Err(_) => lines.send("425 cannot open data connection\r\n")?,
                }
            }
            "RETR" => {

                let listener = match data_listener.take() {
                    Some(l) => l,
                    None => {
                        lines.send("425 no data connection\r\n")?;
                        continue;
                    }
                };
                let full = cwd.join(&arg);
                match std::fs::read(&full) {
                    Ok(payload) => {

                        lines.send("150 opening data connection\r\n")?;
                        if let Ok((mut data, _)) = listener.accept() {

                            let _ = data.write_all(&payload);

                        } else {

                        }
                        lines.send("226 transfer complete\r\n")?;

                    }
                    Err(_) => lines.send("550 no such file\r\n")?,
                }
            }
            "QUIT" => {
                lines.send("221 bye\r\n")?;
                break;
            }
            _ => lines.send("502 not implemented\r\n")?,
        }
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !done.load(std::sync::atomic::Ordering::SeqCst)
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    Ok(())
}
