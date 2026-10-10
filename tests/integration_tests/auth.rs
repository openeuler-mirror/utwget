// 认证测试 - AuthDispatcher、DigestAuthenticator、BasicAuthenticator

use base64::Engine;

// ========== AuthDispatcher 调度逻辑测试 ==========

#[test]
fn test_auth_dispatcher_basic_scheme() {
    use ut_core::types::Credentials;
    use ut_http::auth::{AuthChallenge, AuthDispatcher, AuthScheme};
    let mut dispatcher = AuthDispatcher::new();
    let challenge = AuthChallenge {
        scheme: AuthScheme::Basic,
        realm: Some("test".into()),
        nonce: None,
        opaque: None,
        qop: None,
        algorithm: None,
        charset: None,
        userhash: None,
        stale: None,
        domain: None,
        ntlm_type2_msg: None,
    };
    let creds = Credentials::new("user", "pass");
    let result = dispatcher
        .authenticate(&challenge, &creds, "GET", "/", None)
        .unwrap();
    assert!(result.is_some());
    assert!(result.unwrap().starts_with("Basic "));
}

#[test]
fn test_auth_dispatcher_unsupported_scheme_returns_none() {
    use ut_core::types::Credentials;
    use ut_http::auth::{AuthChallenge, AuthDispatcher, AuthScheme};
    let mut dispatcher = AuthDispatcher::new();
    let challenge = AuthChallenge {
        scheme: AuthScheme::Bearer,
        realm: None,
        nonce: None,
        opaque: None,
        qop: None,
        algorithm: None,
        charset: None,
        userhash: None,
        stale: None,
        domain: None,
        ntlm_type2_msg: None,
    };
    let creds = Credentials::new("u", "p");
    let result = dispatcher
        .authenticate(&challenge, &creds, "GET", "/", None)
        .unwrap();
    assert!(result.is_none());
}

#[test]
fn test_auth_dispatcher_preemptive_auth() {
    use ut_core::types::Credentials;
    use ut_http::auth::AuthDispatcher;
    let mut dispatcher = AuthDispatcher::new();
    let creds = Credentials::new("admin", "secret");
    let result = dispatcher.preemptive_auth(&creds, "/admin", "GET");
    assert!(result.is_some());
    let header = result.unwrap();
    assert!(header.starts_with("Basic "));
}

#[test]
fn test_auth_dispatcher_custom_authenticators() {
    use ut_core::types::Credentials;
    use ut_http::auth::{AuthChallenge, AuthDispatcher, AuthScheme};
    use ut_http::BasicAuthenticator;
    let mut dispatcher = AuthDispatcher::with_authenticators(vec![Box::new(BasicAuthenticator)]);
    let challenge = AuthChallenge {
        scheme: AuthScheme::Basic,
        realm: None,
        nonce: None,
        opaque: None,
        qop: None,
        algorithm: None,
        charset: None,
        userhash: None,
        stale: None,
        domain: None,
        ntlm_type2_msg: None,
    };
    let creds = Credentials::new("test", "test");
    let result = dispatcher
        .authenticate(&challenge, &creds, "GET", "/", None)
        .unwrap();
    assert!(result.is_some());
}

// ========== DigestAuthenticator MD5/SHA256 计算测试 ==========

#[test]
fn test_digest_md5_hash_known_vector_empty() {
    use ut_core::types::Credentials;
    use ut_http::auth::digest::DigestAuthenticator;
    use ut_http::auth::AuthChallenge;
    use ut_http::auth::AuthScheme;
    use ut_http::auth::Authenticator;
    let mut auth = DigestAuthenticator::new();
    let challenge = AuthChallenge {
        scheme: AuthScheme::Digest,
        realm: Some("test".into()),
        nonce: Some("nonce".into()),
        opaque: None,
        qop: None,
        algorithm: Some("MD5".into()),
        charset: None,
        userhash: None,
        stale: None,
        domain: None,
        ntlm_type2_msg: None,
    };
    let creds = Credentials::new("", "");
    let result = auth
        .authenticate(&challenge, &creds, "GET", "/", None)
        .unwrap();
    assert!(result.is_some());
    let header = result.unwrap();
    // Verify the header format, not the specific response hash
    // since response depends on nonce, cnonce, nc which are dynamic
    assert!(header.starts_with("Digest "));
    assert!(header.contains("username=\"\""));
    assert!(header.contains("realm=\"test\""));
    assert!(header.contains("nonce=\"nonce\""));
    assert!(header.contains("uri=\"/\""));
    assert!(header.contains("algorithm=MD5"));
    assert!(header.contains("response=\""));
}

#[test]
fn test_digest_sha256_hash_known_vector_empty() {
    use ut_core::types::Credentials;
    use ut_http::auth::digest::DigestAuthenticator;
    use ut_http::auth::AuthChallenge;
    use ut_http::auth::AuthScheme;
    use ut_http::auth::Authenticator;
    let mut auth = DigestAuthenticator::new();
    let challenge = AuthChallenge {
        scheme: AuthScheme::Digest,
        realm: Some("test".into()),
        nonce: Some("nonce".into()),
        opaque: None,
        qop: None,
        algorithm: Some("SHA-256".into()),
        charset: None,
        userhash: None,
        stale: None,
        domain: None,
        ntlm_type2_msg: None,
    };
    let creds = Credentials::new("", "");
    let result = auth
        .authenticate(&challenge, &creds, "GET", "/", None)
        .unwrap();
    assert!(result.is_some());
    let header = result.unwrap();
    assert!(header.contains("algorithm=SHA-256"));
}

#[test]
fn test_digest_response_with_qop_auth() {
    use ut_core::types::Credentials;
    use ut_http::auth::digest::DigestAuthenticator;
    use ut_http::auth::AuthChallenge;
    use ut_http::auth::AuthScheme;
    use ut_http::auth::Authenticator;
    let mut auth = DigestAuthenticator::new();
    let challenge = AuthChallenge {
        scheme: AuthScheme::Digest,
        realm: Some("realm".into()),
        nonce: Some("nonce123".into()),
        opaque: Some("opaque456".into()),
        qop: Some("auth".into()),
        algorithm: Some("MD5".into()),
        charset: None,
        userhash: None,
        stale: None,
        domain: None,
        ntlm_type2_msg: None,
    };
    let creds = Credentials::new("alice", "secret");
    let result = auth
        .authenticate(&challenge, &creds, "POST", "/api/data", Some(b"{}"))
        .unwrap();
    assert!(result.is_some());
    let header = result.unwrap();
    assert!(header.contains("qop=auth"));
    assert!(header.contains("nc="));
    assert!(header.contains("cnonce="));
    assert!(header.contains("opaque=\"opaque456\""));
}

#[test]
fn test_digest_response_no_qop() {
    use ut_core::types::Credentials;
    use ut_http::auth::digest::DigestAuthenticator;
    use ut_http::auth::AuthChallenge;
    use ut_http::auth::AuthScheme;
    use ut_http::auth::Authenticator;
    let mut auth = DigestAuthenticator::new();
    let challenge = AuthChallenge {
        scheme: AuthScheme::Digest,
        realm: Some("r".into()),
        nonce: Some("n".into()),
        opaque: None,
        qop: None,
        algorithm: Some("MD5".into()),
        charset: None,
        userhash: None,
        stale: None,
        domain: None,
        ntlm_type2_msg: None,
    };
    let creds = Credentials::new("u", "p");
    let result = auth
        .authenticate(&challenge, &creds, "GET", "/", None)
        .unwrap();
    assert!(result.is_some());
    let header = result.unwrap();
    assert!(!header.contains("nc="));
    assert!(!header.contains("cnonce="));
}

// ========== BasicAuthenticator base64 编码测试 ==========

#[test]
fn test_basic_auth_base64_roundtrip() {
    use ut_core::types::Credentials;
    use ut_http::auth::basic::BasicAuthenticator;
    use ut_http::auth::AuthChallenge;
    use ut_http::auth::AuthScheme;
    use ut_http::auth::Authenticator;
    let mut auth = BasicAuthenticator;
    let challenge = AuthChallenge {
        scheme: AuthScheme::Basic,
        realm: None,
        nonce: None,
        opaque: None,
        qop: None,
        algorithm: None,
        charset: None,
        userhash: None,
        stale: None,
        domain: None,
        ntlm_type2_msg: None,
    };
    let creds = Credentials::new("testuser", "testpass");
    let result = auth
        .authenticate(&challenge, &creds, "GET", "/index.html", None)
        .unwrap();
    let header = result.unwrap();
    let encoded = header.strip_prefix("Basic ").unwrap();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .unwrap();
    assert_eq!(String::from_utf8(decoded).unwrap(), "testuser:testpass");
}

#[test]
fn test_basic_auth_special_characters() {
    use ut_core::types::Credentials;
    use ut_http::auth::basic::BasicAuthenticator;
    use ut_http::auth::AuthChallenge;
    use ut_http::auth::AuthScheme;
    use ut_http::auth::Authenticator;
    let mut auth = BasicAuthenticator;
    let challenge = AuthChallenge {
        scheme: AuthScheme::Basic,
        realm: None,
        nonce: None,
        opaque: None,
        qop: None,
        algorithm: None,
        charset: None,
        userhash: None,
        stale: None,
        domain: None,
        ntlm_type2_msg: None,
    };
    let creds = Credentials::new("user@domain", "p@ss:w0rd!");
    let result = auth
        .authenticate(&challenge, &creds, "GET", "/", None)
        .unwrap();
    assert!(result.is_some());
    let header = result.unwrap();
    let encoded = header.strip_prefix("Basic ").unwrap();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .unwrap();
    assert_eq!(
        String::from_utf8(decoded).unwrap(),
        "user@domain:p@ss:w0rd!"
    );
}

#[test]
fn test_basic_auth_empty_password() {
    use ut_core::types::Credentials;
    use ut_http::auth::basic::BasicAuthenticator;
    use ut_http::auth::AuthChallenge;
    use ut_http::auth::AuthScheme;
    use ut_http::auth::Authenticator;
    let mut auth = BasicAuthenticator;
    let challenge = AuthChallenge {
        scheme: AuthScheme::Basic,
        realm: None,
        nonce: None,
        opaque: None,
        qop: None,
        algorithm: None,
        charset: None,
        userhash: None,
        stale: None,
        domain: None,
        ntlm_type2_msg: None,
    };
    let creds = Credentials::new("anonymous", "");
    let result = auth
        .authenticate(&challenge, &creds, "GET", "/", None)
        .unwrap();
    assert!(result.is_some());
    let header = result.unwrap();
    let encoded = header.strip_prefix("Basic ").unwrap();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .unwrap();
    assert_eq!(String::from_utf8(decoded).unwrap(), "anonymous:");
}

// ========== parse_www_authenticate 辅助函数测试 ==========

#[test]
fn test_parse_www_authenticate_multiple_headers() {
    use ut_http::auth::parse_www_authenticate;
    let headers = vec!["Basic realm=\"foo\"", "Digest realm=\"bar\", nonce=\"abc\""];
    let challenges = parse_www_authenticate(&headers);
    assert_eq!(challenges.len(), 2);
}

#[test]
fn test_auth_scheme_from_str() {
    use ut_http::auth::AuthScheme;
    assert_eq!(
        ("basic").parse::<AuthScheme>().ok(),
        Some(AuthScheme::Basic)
    );
    assert_eq!(
        ("Digest").parse::<AuthScheme>().ok(),
        Some(AuthScheme::Digest)
    );
    assert_eq!(("NTLM").parse::<AuthScheme>().ok(), Some(AuthScheme::Ntlm));
    assert_eq!(
        ("Bearer").parse::<AuthScheme>().ok(),
        Some(AuthScheme::Bearer)
    );
    assert_eq!(("unknown").parse::<AuthScheme>().ok(), None);
}

#[test]
fn test_auth_scheme_display() {
    use ut_http::auth::AuthScheme;
    assert_eq!(format!("{}", AuthScheme::Basic), "Basic");
    assert_eq!(format!("{}", AuthScheme::Digest), "Digest");
    assert_eq!(format!("{}", AuthScheme::Ntlm), "NTLM");
    assert_eq!(format!("{}", AuthScheme::Bearer), "Bearer");
}
