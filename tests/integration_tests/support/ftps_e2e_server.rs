//! FTPS 服务器 fixture（审查 5-6：两个测试目标共享——compatibility 目标
//! 只用 TLS 片段，FTPS 专属函数在该目标为死代码，整文件 allow）。
#![allow(dead_code)]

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
\
MIIDCTCCAfGgAwIBAgIUfCXJLYQk+dkzkhUBVtPUMJSdfwIwDQYJKoZIhvcNAQEL
\
BQAwGTEXMBUGA1UEAwwOdXR3Z2V0LXRlc3QtY2EwHhcNMjYxMDEzMDcxMzEwWhcN
\
MzYxMDEwMDcxMzEwWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwggEiMA0GCSqGSIb3
\
DQEBAQUAA4IBDwAwggEKAoIBAQC4owgSLs1i5mHyJERYrlIAzMoGyq6VtUZCamU6
\
qfOmsN9o3V3EVIfyzXTuPbFO33tUzjlt5I7ivMHIi3uC26uKdq3Ua+T+UD6uamb7
\
5SDDeouMbcdXZFr/EFLRWvQVDFD8ViqISafs35tT4ki/Ipu2f7qteDXMOQ25fwey
\
VXZr1PsdBO0JNR7FfLNjER0tVKrpFS3Ob9Zin7rzt+JuZIEZ94jLL1+DnRnY8ccG
\
02nvFUHa8PUVshjQvEIVoFa2uzrC3nMW9hztobr1ZNPW+oMnhtzwHfGAtNwb8oH3
\
QDuqwvbMCuakZkCLuwM8ievsDWTnaKSQLsdNTSS63VQktKqlAgMBAAGjTjBMMAkG
\
A1UdEwQCMAAwDgYDVR0PAQH/BAQDAgWgMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBoG
\
A1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAAATANBgkqhkiG9w0BAQsFAAOCAQEAwXJr
\
2iiN2vRAZn2EDxnyvUYtkYbg9zSV62iU3D5i+/kBTPEfUhV29mxwMed2e+adRsrq
\
ZuoETo4qYbsYZvpWm3dWbqisYTu2lKrbkVDdzVxRc0m5Hy/f1aSrPJ/Yx1vGlpQD
\
oaJy1MS3Z16A1peVGen4VcP2ZCykdssIMwADFsU84XAEWhYLCy+M+8nBB+9g6Aex
\
0nkFwehaVXZ9PkOK0D4pMBDZ+Dfqmnjj+SGlQy8nyDZM/yZrKAhwS8PWHg+7ZDYZ
\
l7m4qCdIQoJOMPhycfs3AaJUQwsxqLXlAoBsEZDN93VqXnpqfJndlOUbcftBSPfq
\
pUrFmnlfIpfcHCyTJg==
\
-----END CERTIFICATE-----";

pub const CA_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
\
MIIC4zCCAcugAwIBAgIUBzUWUMCDsaRPNGVNFg1iEBdIfIkwDQYJKoZIhvcNAQEL
\
BQAwGTEXMBUGA1UEAwwOdXR3Z2V0LXRlc3QtY2EwHhcNMjYxMDEzMDcxMzEwWhcN
\
MzYxMDEwMDcxMzEwWjAZMRcwFQYDVQQDDA51dHdnZXQtdGVzdC1jYTCCASIwDQYJ
\
KoZIhvcNAQEBBQADggEPADCCAQoCggEBANyAV3YUcSU+v052/I6mKo3Jp38I8tHG
\
k6BwsXFIQPk/AZyZtnSq7x8TajxpwqCA/nMYY3XeuHkid3/rrhKEhHOlez/DSVBq
\
SAanN148/Ys0g2QeiMY1WQnhr0iDUnTQ1tee8+95Vxv2IqcXr5OjBRHCibPWgIe6
\
+LmeQJZ+1uPCIB0VMUOylmeWi7kVbgo9pVB7K588IWKwD9+934pRhwr8++g+mPd1
\
t3CG6pKBLe16rV8ZAe4aSElITlRCqe4A/nmxWNpnoiQKfy9bG08QxKJJQMAdiKKB
\
jh+5Mk9nyYc/vx5zrZ0zCyd86sLGE+1Z51SOqmeMFTkQ+CSZLd3Dhy0CAwEAAaMj
\
MCEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAgQwDQYJKoZIhvcNAQEL
\
BQADggEBAFLIrQeFq3Ii1/VPEz6MohL09f+JWAUdRPmPDERwXs7JKyI3T1kBrovO
\
TXg+ADUwkTDIDZfkVK7/WSp3+k1RC6HqBLRILvQyBJLfoWUR3pi6Hn9uo6jx1zXc
\
Z5yN5fB/ah1aN7HXaSdZUTRXRymvSYFn0bNXWd5FBbZHtR6ZP0MAqMIuL8CtwC+v
\
uMIRcm36M9rvauGNHX3CG2vJbXzWRvc7YzDEUKc2TZMShlJvrpCAtD6B2FWcbgo/
\
J/xaV/Mpb1Mu8pS17tW3k9jZ1gXGwp9jNsDfyMw1gHRQMeB8mf00KXkBcT4GdYMV
\
9oZKvC96i3ysrAITdY9BQj5IMRZHh3o=
\
-----END CERTIFICATE-----";

// 审查 5-1：服务器呈现完整链（叶子在前、CA 在后）——客户端信任
// CA 即可校验叶子。

pub const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
\
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC4owgSLs1i5mHy
\
JERYrlIAzMoGyq6VtUZCamU6qfOmsN9o3V3EVIfyzXTuPbFO33tUzjlt5I7ivMHI
\
i3uC26uKdq3Ua+T+UD6uamb75SDDeouMbcdXZFr/EFLRWvQVDFD8ViqISafs35tT
\
4ki/Ipu2f7qteDXMOQ25fweyVXZr1PsdBO0JNR7FfLNjER0tVKrpFS3Ob9Zin7rz
\
t+JuZIEZ94jLL1+DnRnY8ccG02nvFUHa8PUVshjQvEIVoFa2uzrC3nMW9hztobr1
\
ZNPW+oMnhtzwHfGAtNwb8oH3QDuqwvbMCuakZkCLuwM8ievsDWTnaKSQLsdNTSS6
\
3VQktKqlAgMBAAECggEAZJ6cMGSHE0WfzPjMslNVZxAzbN4ZpIZkYp9eyUiC+q1b
\
Iue4SN0UNVKYTZkbPnN137J/A49R+uiI5oR068xQwKWKd7/QzHLopd5gfxfP8hef
\
YwkUYGDVYjkAGQ1rBOlwXQOMLDePpvv4xw8DO/5dQ2h6UDy5fLD+9L7wb9Q5M+uw
\
pD2U40tRkwN1pC2pVQK5A8UhNZc0C7nN2RbUChObcHsVVgHisbKWvxSLhcqmQUyy
\
FOylrCzQFiCJ8ViLmdyIscvJmLi6/FziltrFirg0Imqhvw/CvMT1tgIvxn+IWPen
\
DC63xEcHpIkTapKhUQ+VjjuejtXsWG0X+U1Jf4FChQKBgQDsH1DEq648YqpMNYAv
\
RuMgCmISfwSpelmJ1f3ypD1eCT7uIShnVMP4kvrw3CsiEjOOA7NDvNjdKLok869n
\
dpt31yA+K9RZk/FPzMnASf7tDWdcMyi72wbHZtqYHZFX2QIiR2w48lDNZmPaXB0q
\
Q5c4HPbk+OyzFcEAnzV17w5IJwKBgQDILiZRt7RHgCcLJwi3AQACtoP+FOs3qrI6
\
letUV04KV75gJv1z44w8uK0uuvHv8TebRagWkM32mgFEek9mb0fKNyNipyZLltFK
\
bMT9vEOGJFbEEWfpOhQMILDbB4p4nQFGt69xyWb8F0PK32vGeEtZioF7vJW5//Ui
\
CJ+KVwhKUwKBgHQhvs7MBYkLmeibk60s9z5l/PBN6pQUaf9h8WGqp8gdUgc65a1U
\
woH6gFOAZfJ+8z5Q0ZVqR1sW0d6kv8tqSXK6qtAJLIrWOaRe+4eInUooAoMVYl5q
\
jj36d17DhB2pzOPhLvgfLeCoEEpwbaPA1JoznLbnOzulYmSU6W1UoziXAoGBALwM
\
RmkLtqpYY9UhNRmdMeJajIIaKqDflJBel3Rik2g55xgyaHP+dZXxMpcsfOyXYFJX
\
zEBuhV08bSZj88TZksoOpAof1WS66B8PMLrfqVsRNgT4CPJaYczGxPztB5KogzNo
\
iMLOnRUB0eh5m6gVB0u1Rk/z53+USDZRfXYarioLAoGBAJ+5V3bmRmK0gr3SYSrT
\
0/kATThuBiaCfBXKytUxgZRv15/WbNMmgFX6Dt/8yRqyJvCPynZdg807bH9MqKFO
\
inZZNL38NrX3ubE+BGLqA9HD3NJbcUYsURYCNLVki3U5+YFRDqVVcCDgMFPF7EdD
\
apxnGXI9JE6RGs/ip9RoohbB
\
-----END PRIVATE KEY-----";

pub fn server_tls_config() -> Arc<ServerConfig> {
    // 审查 5-1：证书链（叶子在前、CA 在后）——此前单张自签名 CA 证书
    // 被当作终端实体呈现（CaUsedAsEndEntity 被拒）。
    let certs: Vec<CertificateDer<'static>> = vec![
        CertificateDer::from_pem_slice(CERT_PEM.as_bytes()).expect("parse leaf cert pem"),
        CertificateDer::from_pem_slice(CA_CERT_PEM.as_bytes()).expect("parse ca cert pem"),
    ];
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
