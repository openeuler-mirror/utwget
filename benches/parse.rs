//! 热路径基准（审查 §6-I6）：URL 解析 / HTTP 响应头解析 / wgetrc
//! 解析——下载主循环与递归爬取的每请求开销。
//!
//! 运行：`cargo bench`（criterion，stable 可用）。

use criterion::{criterion_group, criterion_main, Criterion};
use std::hint::black_box;

fn bench_parse_url(c: &mut Criterion) {
    let urls = [
        "https://example.com/path/to/file.html?a=1&b=2#frag",
        "http://example.com/",
        "https://sub.example.com:8443/deep/dir/file.css",
    ];
    c.bench_function("parse_url", |b| {
        b.iter(|| {
            for u in urls {
                let parsed = ut_core::url::ParsedUrl::parse(black_box(u)).unwrap();
                black_box(&parsed);
            }
        })
    });
}

fn bench_parse_response_head(c: &mut Criterion) {
    let head: &[u8] = b"HTTP/1.1 200 OK\r\n\
Content-Type: text/html; charset=utf-8\r\n\
Content-Length: 1234\r\n\
Set-Cookie: a=1; Path=/\r\n\
Set-Cookie: b=2; Path=/x\r\n\
Server: nginx\r\n\
\r\n";
    c.bench_function("parse_response_head", |b| {
        b.iter(|| ut_http::response::parse_response_head(black_box(head)).unwrap())
    });
}

fn bench_parse_wgetrc(c: &mut Criterion) {
    let content = "tries = 10\nwait = 2\nquiet = on\nreclevel = 5\ndir_prefix = /tmp\nuser_agent = bench/1.0\n";
    c.bench_function("parse_wgetrc", |b| {
        b.iter(|| {
            let commands = utwget_cli::wgetrc::WgetrcParser::parse_str(black_box(content)).unwrap();
            black_box(commands)
        })
    });
}

criterion_group!(
    benches,
    bench_parse_url,
    bench_parse_response_head,
    bench_parse_wgetrc
);
criterion_main!(benches);
