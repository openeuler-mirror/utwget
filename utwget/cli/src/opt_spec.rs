//! Declarative option metadata.
//!
//! Historically the semantics of a boolean option lived in several parallel
//! lists: the clap `#[arg]` declaration (`args.rs`), the `--no-FOO` negation
//! match (`config_mapping.rs`) and the wgetrc `on`/`off` match (`wgetrc.rs`).
//! This module is the beginning of a single declarative home for the parts
//! that cannot be derived from clap.
//!
//! [`NEGATIONS`] is the single source of truth for what `--no-FOO` does to the
//! configuration. The *set* of negatable options is still derived from clap
//! (`args::boolean_option_names`), and a regression test asserts every clap
//! boolean has an entry here, so the two can never drift.

use ut_core::Config;

/// A `--no-FOO` negation target.
pub struct NegationSpec {
    /// The canonical long-option name(s) the negation applies to (without the
    /// `no-` prefix), including accepted aliases.
    pub names: &'static [&'static str],
    /// The action `--no-FOO` performs on the configuration.
    pub apply: fn(&mut Config),
}

/// Declarative `--no-FOO` table.
///
/// Options that declare their own `--no-FOO` in clap are handled there and need
/// no entry. Entries whose names differ only by alias share one action.
pub const NEGATIONS: &[NegationSpec] = &[
    NegationSpec {
        names: &["recursive"],
        apply: |c| c.recursive.enabled = false,
    },
    NegationSpec {
        names: &["quiet"],
        apply: |c| {
            c.quiet = false;
            c.verbose = 1;
        },
    },
    NegationSpec {
        names: &["debug"],
        apply: |c| c.debug = false,
    },
    NegationSpec {
        names: &["background"],
        apply: |c| c.background = false,
    },
    NegationSpec {
        names: &["timestamping"],
        apply: |c| c.timestamping = false,
    },
    NegationSpec {
        names: &["continue"],
        apply: |c| c.continue_download = false,
    },
    NegationSpec {
        names: &["page-requisites"],
        apply: |c| c.page_requisites = false,
    },
    NegationSpec {
        names: &["convert-links"],
        apply: |c| c.convert_links = false,
    },
    NegationSpec {
        names: &["backup-converted"],
        apply: |c| c.backup_converted = false,
    },
    NegationSpec {
        names: &["convert-file-only"],
        apply: |c| c.convert_file_only = false,
    },
    NegationSpec {
        names: &["delete-after"],
        apply: |c| c.delete_after = false,
    },
    NegationSpec {
        names: &["content-disposition"],
        apply: |c| c.content_disposition = false,
    },
    NegationSpec {
        names: &["auth-no-challenge"],
        apply: |c| c.auth_without_challenge = false,
    },
    NegationSpec {
        names: &["content-on-error"],
        apply: |c| c.http.content_on_error = false,
    },
    NegationSpec {
        names: &["save-headers"],
        apply: |c| c.http.save_headers = false,
    },
    NegationSpec {
        names: &["https-only"],
        apply: |c| c.http.https_only = false,
    },
    NegationSpec {
        names: &["span-hosts"],
        apply: |c| c.recursive.span_hosts = false,
    },
    NegationSpec {
        names: &["relative"],
        apply: |c| c.recursive.relative_only = false,
    },
    NegationSpec {
        names: &["protocol-directories"],
        apply: |c| c.protocol_directories = false,
    },
    NegationSpec {
        names: &["force-directories"],
        apply: |c| c.force_directories = false,
    },
    NegationSpec {
        names: &["retr-symlinks"],
        apply: |c| c.ftp.retrieve_symlinks = false,
    },
    NegationSpec {
        names: &["retry-connrefused"],
        apply: |c| c.retry_connrefused = false,
    },
    NegationSpec {
        names: &["retry-on-host-error"],
        apply: |c| c.retry_on_host_error = false,
    },
    NegationSpec {
        names: &["spider"],
        apply: |c| c.recursive.spider = false,
    },
    NegationSpec {
        names: &["strict-comments"],
        apply: |c| c.recursive.strict_comments = false,
    },
    NegationSpec {
        names: &["trust-server-names"],
        apply: |c| c.trust_server_names = false,
    },
    NegationSpec {
        names: &["unlink"],
        apply: |c| c.unlink = false,
    },
    NegationSpec {
        names: &["xattr"],
        apply: |c| c.xattr = false,
    },
    NegationSpec {
        names: &["preserve-permissions"],
        apply: |c| c.preserve_permissions = false,
    },
    NegationSpec {
        names: &["backups"],
        apply: |c| c.backups = None,
    },
    NegationSpec {
        names: &["follow-ftp"],
        apply: |c| c.ftp.follow_ftp = false,
    },
    NegationSpec {
        names: &["keep-session-cookies"],
        apply: |c| c.cookie.keep_session_cookies = false,
    },
    NegationSpec {
        names: &["parent"],
        apply: |c| c.recursive.no_parent = false,
    },
    NegationSpec {
        names: &["clobber"],
        apply: |c| c.noclobber = false,
    },
    NegationSpec {
        names: &["directories"],
        apply: |c| c.no_directories = false,
    },
    NegationSpec {
        names: &["host-directories"],
        apply: |c| c.no_host_directories = false,
    },
    NegationSpec {
        names: &["remove-listing"],
        apply: |c| c.ftp.remove_listing = true,
    },
    NegationSpec {
        names: &["glob"],
        apply: |c| c.ftp.glob = true,
    },
    NegationSpec {
        names: &["passive-ftp"],
        apply: |c| c.ftp.passive = false,
    },
    NegationSpec {
        names: &["check-certificate"],
        apply: |c| c.tls.check_certificate = ut_core::types::CheckCertMode::On,
    },
    NegationSpec {
        names: &["iri"],
        apply: |c| c.iri.enabled = false,
    },
    NegationSpec {
        names: &["netrc"],
        apply: |c| c.use_netrc = false,
    },
    NegationSpec {
        names: &["dns-cache"],
        apply: |c| c.no_dns_cache = false,
    },
    NegationSpec {
        names: &["http-keep-alive"],
        apply: |c| c.http.keep_alive = false,
    },
    NegationSpec {
        names: &["adjust-extension", "html-extension"],
        apply: |c| c.adjust_extension = false,
    },
    NegationSpec {
        names: &["block-private-redirects"],
        apply: |c| c.block_private_redirects = false,
    },
    NegationSpec {
        names: &["force-html"],
        apply: |c| c.force_html = false,
    },
    NegationSpec {
        names: &["ftps-implicit"],
        apply: |c| c.ftp.ftps_implicit = false,
    },
    NegationSpec {
        names: &["ftps-resume-ssl"],
        apply: |c| c.ftp.ftps_resume_ssl = false,
    },
    NegationSpec {
        names: &["ftps-clear-data-connection"],
        apply: |c| c.ftp.ftps_clear_data = false,
    },
    NegationSpec {
        names: &["ftps-fallback-to-ftp"],
        apply: |c| c.ftp.ftps_fallback = false,
    },
    NegationSpec {
        names: &["htmlify"],
        apply: |c| c.ftp.htmlify = false,
    },
    NegationSpec {
        names: &["http1.1"],
        apply: |c| c.http.force_http1_1 = false,
    },
    NegationSpec {
        names: &["http2"],
        apply: |c| c.http.force_http2 = false,
    },
    NegationSpec {
        names: &["ignore-case"],
        apply: |c| c.ignore_case = false,
    },
    NegationSpec {
        names: &["ignore-length"],
        apply: |c| c.ignore_length = false,
    },
    NegationSpec {
        names: &["inet4-only"],
        apply: |c| c.force_ipv4 = false,
    },
    NegationSpec {
        names: &["inet6-only"],
        apply: |c| c.force_ipv6 = false,
    },
    NegationSpec {
        names: &["keep-badhash"],
        apply: |c| c.metalink.keep_badhash = false,
    },
    NegationSpec {
        names: &["metalink"],
        apply: |c| c.metalink.enabled = false,
    },
    NegationSpec {
        names: &["metalink-over-http"],
        apply: |c| c.metalink.over_http = false,
    },
    NegationSpec {
        names: &["random-wait"],
        apply: |c| c.random_wait = false,
    },
    NegationSpec {
        names: &["server-response"],
        apply: |c| c.server_response = false,
    },
    NegationSpec {
        names: &["warc-cdx"],
        apply: |c| c.warc.cdx = false,
    },
    NegationSpec {
        names: &["ask-password", "help", "version", "mirror", "show-progress"],
        apply: |_c| {},
    },
];

/// Apply one `--no-FOO` negation (canonical long name without the `no-`
/// prefix) to the configuration. Returns `false` when the name is not a known
/// negation target (used by the coverage regression test).
pub fn apply_negation(config: &mut Config, name: &str) -> bool {
    match NEGATIONS.iter().find(|spec| spec.names.contains(&name)) {
        Some(spec) => {
            (spec.apply)(config);
            true
        }
        None => false,
    }
}
