//! In-process FTPS server fixture (from ftps_e2e.rs) for proxy e2e tests.
//!
//! Implements explicit-mode FTPS (AUTH TLS) with the command subset the
//! client uses. The data connection is PLAIN (PROT C) for simplicity.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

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
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "handshake stuck",
            ));
        }
        if conn.wants_write() {
            conn.write_tls(stream)?;
            continue;
        }
        if conn.wants_read() {
            if conn.read_tls(stream)? == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "eof",
                ));
            }
            conn.process_new_packets()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        }
    }
    Ok(conn)
}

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
            self.conn
                .process_new_packets()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            {
                let mut reader = self.conn.reader();
                let mut tmp = [0u8; 4096];
                loop {
                    match reader.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) => return Err(e),
                    }
                }
            }
            if self.buf.iter().any(|b| *b == b'\n') {
                continue;
            }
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

pub fn spawn_ftps_server(root: PathBuf, done: Arc<AtomicBool>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let cfg = server_tls_config();
    {
        let root = root.clone();
        let done2 = done.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let cfg = cfg.clone();
                let root = root.clone();
                let d = done2.clone();
                std::thread::spawn(move || {
                    let _ = handle_ftps_conn(stream, cfg, root, d);
                });
            }
        });
    }
    port
}

fn handle_ftps_conn(
    stream: TcpStream,
    cfg: Arc<ServerConfig>,
    root: PathBuf,
    _done: Arc<AtomicBool>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    let mut stream = stream;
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
    let tls_conn = tls_accept(&mut stream, cfg)?;
    let mut tls = TlsLines::new(tls_conn, &mut stream);
    let mut cwd = root.clone();
    let mut data_listener: Option<TcpListener> = None;
    loop {
        let cmd = tls.read_line()?;
        if cmd == "EPSV" {
            tls.send("502 EPSV not implemented\r\n")?;
            continue;
        }
        let (verb, arg) = match cmd.split_once(' ') {
            Some((v, a)) => (v.to_ascii_uppercase(), a.to_string()),
            None => (cmd.to_ascii_uppercase(), String::new()),
        };
        match verb.as_str() {
            "USER" => tls.send("331 need password\r\n")?,
            "PASS" => tls.send("230 logged in\r\n")?,
            "PBSZ" => tls.send("200 PBSZ=0\r\n")?,
            "PROT" => tls.send("200 PROT accepted\r\n")?,
            "TYPE" => tls.send("200 type set\r\n")?,
            "CWD" => {
                let target = root.join(arg.trim_start_matches('/'));
                if target.is_dir() {
                    cwd = target;
                    tls.send("250 ok\r\n")?;
                } else {
                    tls.send("550 no such directory\r\n")?;
                }
            }
            "PASV" => {
                let l = TcpListener::bind("127.0.0.1:0")?;
                let p = l.local_addr()?.port();
                tls.send(&format!(
                    "227 Entering Passive Mode (127,0,0,1,{},{})",
                    p / 256,
                    p % 256
                ))?;
                data_listener = Some(l);
            }
            "RETR" => {
                let listener = data_listener.take().ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::NotFound, "no data conn")
                })?;
                let full = cwd.join(&arg);
                let payload = std::fs::read(&full)?;
                tls.send("150 ok\r\n")?;
                if let Ok((mut data, _)) = listener.accept() {
                    data.write_all(&payload)?;
                }
                tls.send("226 transfer complete\r\n")?;
            }
            "QUIT" => {
                tls.send("221 bye\r\n")?;
                break;
            }
            _ => tls.send("502 not implemented\r\n")?,
        }
    }
    Ok(())
}
