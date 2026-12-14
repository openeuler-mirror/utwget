//! Tests for FTP data connection helpers (ut_ftp::data_conn).
//!
//! Regression coverage for M9: PASV responses WITHOUT parentheses

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use ut_ftp::data_conn::parse_pasv_response;

fn addr(o: [u8; 4], port: u16) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(o[0], o[1], o[2], o[3]),
        port,
    ))
}

#[test]
fn pasv_parenthesized_form() {
    let a = parse_pasv_response("227 Entering Passive Mode (127,0,0,1,20,30)").unwrap();
    assert_eq!(a, addr([127, 0, 0, 1], 20 * 256 + 30));
}

#[test]
fn pasv_parenless_form_accepted() {
    let a = parse_pasv_response("227 Entering Passive Mode 10,0,0,1,20,30").unwrap();
    assert_eq!(a, addr([10, 0, 0, 1], 20 * 256 + 30));
}

#[test]
fn pasv_parenless_leading_text() {
    let a = parse_pasv_response("227 Entering passive mode. Host: 192,168,1,5,200,1").unwrap();
    assert_eq!(a, addr([192, 168, 1, 5], 200 * 256 + 1));
}

#[test]
fn pasv_parenthesized_takes_priority() {
    // If both forms exist, the parenthesized one wins (first match).
    let a = parse_pasv_response("227 OK (1,2,3,4,5,6) ignored 9,9,9,9,9,9").unwrap();
    assert_eq!(a, addr([1, 2, 3, 4], 5 * 256 + 6));
}

#[test]
fn pasv_parenless_run_terminated_by_other_digits() {
    // The digit scan must stop at a non-comma boundary; the FIRST valid
    // 6-number run wins.
    let a = parse_pasv_response("227 mode 12,34 end (5,6,7,8,9,10)").unwrap();
    assert_eq!(a, addr([5, 6, 7, 8], 9 * 256 + 10));
}

#[test]
fn pasv_garbage_rejected() {
    assert!(parse_pasv_response("227 huh?").is_err());
    assert!(parse_pasv_response("227 1,2,3").is_err());
    assert!(parse_pasv_response("227 300,0,0,1,20,30").is_err()); // out of u8 range
}

#[test]
fn pasv_empty_parens_rejected() {
    assert!(parse_pasv_response("227 ()").is_err());
}

// EPSV 端口解析

use ut_ftp::data_conn::parse_epsv_port;

#[test]
fn epsv_port_standard_form() {
    assert_eq!(
        parse_epsv_port("Entering Extended Passive Mode (|||6446|)").unwrap(),
        6446
    );
}

#[test]
fn epsv_port_extended_form_with_addr() {
    assert_eq!(parse_epsv_port("(2|1|132.235.1.2|6446|)").unwrap(), 6446);
}

#[test]
fn epsv_port_rejects_garbage() {
    assert!(parse_epsv_port("no parens").is_err());
    assert!(
        parse_epsv_port("(|||0|)").is_err(),
        "port 0 must be rejected"
    );
}

// Injected connector must be consulted for passive data connections
// (previously the data channel connected directly, bypassing the hardened
// DNS/SSRF/timeout pipeline).

use std::io;
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ut_ftp::command::Transport;
use ut_ftp::data_conn::enter_pasv;

struct MockCtrl {
    resp: Vec<u8>,
    pos: usize,
    peer: SocketAddr,
}

impl Transport for MockCtrl {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = std::cmp::min(buf.len(), self.resp.len() - self.pos);
        buf[..n].copy_from_slice(&self.resp[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
    fn write_all(&mut self, _buf: &[u8]) -> io::Result<()> {
        Ok(())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.peer)
    }
}

fn mock_ctrl_for_pasv(ip: Ipv4Addr, port: u16) -> MockCtrl {
    let o = ip.octets();
    let resp = format!(
        "227 Entering Passive Mode ({},{},{},{},{},{})\r\n",
        o[0],
        o[1],
        o[2],
        o[3],
        port / 256,
        port % 256
    );
    MockCtrl {
        resp: resp.into_bytes(),
        pos: 0,
        peer: "127.0.0.1:2121".parse().unwrap(),
    }
}

#[test]
fn pasv_data_connection_goes_through_connector() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let data_port = listener.local_addr().unwrap().port();
    let mut ctrl = mock_ctrl_for_pasv(Ipv4Addr::LOCALHOST, data_port);

    let seen: Arc<Mutex<Option<(String, u16)>>> = Arc::new(Mutex::new(None));
    let seen2 = Arc::clone(&seen);
    let connector: ut_ftp::TcpConnector = Arc::new(move |host: &str, port: u16| {
        *seen2.lock().unwrap() = Some((host.to_string(), port));
        std::net::TcpStream::connect(("127.0.0.1", port))
    });

    enter_pasv(&mut ctrl, Some(Duration::from_secs(2)), Some(&connector))
        .expect("connector-backed data connection should succeed");
    assert_eq!(
        seen.lock().unwrap().clone(),
        Some(("127.0.0.1".to_string(), data_port)),
        "injected connector must receive the PASV-advertised address"
    );
}

#[test]
fn pasv_data_connection_fails_closed_when_connector_blocks() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let data_port = listener.local_addr().unwrap().port();
    let mut ctrl = mock_ctrl_for_pasv(Ipv4Addr::LOCALHOST, data_port);

    let connector: ut_ftp::TcpConnector =
        Arc::new(|_host: &str, _port: u16| Err(io::Error::other("blocked private data address")));

    let err = enter_pasv(&mut ctrl, Some(Duration::from_secs(2)), Some(&connector))
        .err()
        .expect("connector rejection must surface as an error");
    assert!(
        err.to_string().contains("blocked private data address"),
        "got: {}",
        err
    );
}
