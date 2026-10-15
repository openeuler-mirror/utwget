//! HTTP reason phrases and command-line redaction used by WARC records.

/// Returns a standard HTTP reason phrase for the given status code.
pub(super) fn http_status_text(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        101 => "Switching Protocols",
        102 => "Processing",
        103 => "Early Hints",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        203 => "Non-Authoritative Information",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        417 => "Expectation Failed",
        418 => "I'm a teapot",
        421 => "Misdirected Request",
        422 => "Unprocessable Content",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        _ => "",
    }
}

/// Redact sensitive values from a command line before persisting it into the
/// WARC `warcinfo` and `wget_arguments.txt` records.
pub fn redact_arguments(args: &[String]) -> String {
    const SENSITIVE: &[&str] = &[
        "--password",
        "--http-password",
        "--ftp-password",
        "--proxy-password",
        "--post-data",
        "--body-data",
        "--body-file",
    ];
    let mut out: Vec<String> = Vec::with_capacity(args.len());
    let mut redact_next = false;
    for arg in args {
        if redact_next {
            out.push("REDACTED".to_string());
            redact_next = false;
            continue;
        }
        if let Some((name, _)) = arg.split_once('=') {
            if SENSITIVE.contains(&name) {
                out.push(format!("{}=REDACTED", name));
                continue;
            }
        }
        if SENSITIVE.contains(&arg.as_str()) {
            out.push(arg.clone());
            redact_next = true;
            continue;
        }
        out.push(redact_url_userinfo(arg));
    }
    out.join(" ")
}

/// Mask the userinfo (`user:password@`) of a URL argument.
fn redact_url_userinfo(arg: &str) -> String {
    let Some(scheme_end) = arg.find("://") else {
        return arg.to_string();
    };
    let start = scheme_end + 3;
    // The authority ends at the first path separator.
    let authority_end = arg[start..]
        .find('/')
        .map(|i| start + i)
        .unwrap_or(arg.len());
    let Some(at_rel) = arg[start..authority_end].rfind('@') else {
        return arg.to_string();
    };
    let at = start + at_rel;
    format!("{}REDACTED@{}", &arg[..start], &arg[at + 1..])
}
