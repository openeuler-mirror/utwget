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

use crate::args::Args;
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

/// A wgetrc `key = on|off` boolean option.
pub struct OnOffSpec {
    /// Accepted key spellings (post-`normalize_wgetrc_key`).
    pub names: &'static [&'static str],
    /// Apply the boolean to the configuration.
    pub apply: fn(&mut Config, bool),
}

/// Build the `ONOFF` table from `["name", "alias"] => |config, flag| { .. }`
/// entries. The parameter identifiers are supplied by the call site so the
/// body resolves them without macro hygiene surprises.
macro_rules! onoff_table {
    ($([$($name:literal),+ $(,)?] => |$c:ident, $f:ident| $body:block),* $(,)?) => {
        &[
            $(
                OnOffSpec {
                    names: &[$($name),+],
                    apply: { fn setter($c: &mut Config, $f: bool) $body setter },
                }
            ),*
        ]
    };
}

/// Declarative wgetrc `on`/`off` table (single source for boolean wgetrc
/// variables). Simple field assignment options are exact aliases of their CLI
/// counterparts; the special cases (inverted fields, `mirror`, feature-gated
/// `hsts`, ...) carry their bespoke bodies verbatim.
pub const ONOFF: &[OnOffSpec] = onoff_table! {
    ["verbose"] => |c, flag| {
        if flag {
            c.verbose = c.verbose.max(1);
        } else {
            c.verbose = 0;
        }
    },
    ["quiet"] => |c, flag| { c.quiet = flag; },
    ["timestamping"] => |c, flag| { c.timestamping = flag; },
    ["noclobber", "no_clobber", "no-clobber"] => |c, flag| { c.noclobber = flag; },
    ["continue_download", "continue-download", "continue"] => |c, flag| { c.continue_download = flag; },
    ["background"] => |c, flag| { c.background = flag; },
    ["debug"] => |c, flag| { c.debug = flag; },
    ["server_response", "server-response"] => |c, flag| { c.server_response = flag; },
    ["force_html", "force-html"] => |c, flag| { c.force_html = flag; },
    ["recursive"] => |c, flag| { c.recursive.enabled = flag; },
    ["page_requisites", "page-requisites"] => |c, flag| { c.page_requisites = flag; },
    ["delete_after", "delete-after"] => |c, flag| { c.delete_after = flag; },
    ["convert_links", "convert-links"] => |c, flag| { c.convert_links = flag; },
    ["backup_converted", "backup-converted"] => |c, flag| { c.backup_converted = flag; },
    ["adjust_extension", "adjust-extension"] => |c, flag| { c.adjust_extension = flag; },
    ["random_wait", "random-wait"] => |c, flag| { c.random_wait = flag; },
    ["retry_connrefused", "retry-connrefused"] => |c, flag| { c.retry_connrefused = flag; },
    ["spider"] => |c, flag| { c.recursive.spider = flag; },
    ["content_disposition", "content-disposition"] => |c, flag| { c.content_disposition = flag; },
    ["auth_without_challenge", "auth-without-challenge", "auth_no_challenge"] => |c, flag| { c.auth_without_challenge = flag; },
    ["if_modified_since", "if-modified-since"] => |c, flag| { c.if_modified_since = flag; },
    ["use_server_timestamps", "use-server-timestamps"] => |c, flag| { c.use_server_timestamps = flag; },
    ["save_headers", "save-headers"] => |c, flag| { c.http.save_headers = flag; },
    ["content_on_error", "content-on-error"] => |c, flag| { c.http.content_on_error = flag; },
    ["https_only", "https-only"] => |c, flag| { c.http.https_only = flag; },
    ["span_hosts", "span-hosts"] => |c, flag| { c.recursive.span_hosts = flag; },
    ["relative"] => |c, flag| { c.recursive.relative_only = flag; },
    ["no_parent", "no-parent"] => |c, flag| { c.recursive.no_parent = flag; },
    ["follow_ftp", "follow-ftp"] => |c, flag| { c.ftp.follow_ftp = flag; },
    ["no_host_directories", "no-host-directories"] => |c, flag| { c.no_host_directories = flag; },
    ["protocol_directories", "protocol-directories"] => |c, flag| { c.protocol_directories = flag; },
    ["check_certificate", "check-certificate"] => |c, flag| {
        c.tls.check_certificate = if flag {
            ut_core::CheckCertMode::On
        } else {
            ut_core::CheckCertMode::Off
        };
    },
    ["keep_alive", "keep-alive", "http_keep_alive"] => |c, flag| { c.http.keep_alive = flag; },
    ["cookies"] => |c, flag| { c.cookie.enabled = flag; },
    ["keep_session_cookies", "keep-session-cookies"] => |c, flag| { c.cookie.keep_session_cookies = flag; },
    ["glob"] => |c, flag| { c.ftp.glob = flag; },
    ["passive_ftp", "passive-ftp"] => |c, flag| { c.ftp.passive = flag; },
    ["remove_listing", "remove-listing"] => |c, flag| { c.ftp.remove_listing = flag; },
    ["convert_file_only", "convert-file-only", "convertfileonly"] => |c, flag| { c.convert_file_only = flag; },
    ["preserve_permissions", "preserve-permissions", "preservepermissions"] => |c, flag| { c.preserve_permissions = flag; },
    ["add_host_dir", "add-host-dir", "addhostdir"] => |c, flag| { c.no_host_directories = !flag; },
    ["warc_cdx", "warc-cdx", "warccdx"] => |c, flag| { c.warc.cdx = flag; },
    ["warc_compression", "warc-compression", "warccompression"] => |c, flag| { c.warc.compression = flag; },
    ["warc_digests", "warc-digests", "warcdigests"] => |c, flag| { c.warc.digests = flag; },
    ["warc_keep_log", "warc-keep-log", "warckeeplog"] => |c, flag| { c.warc.keep_log = flag; },
    ["retrieve_symlinks", "retr-symlinks", "retr_symlinks"] => |c, flag| { c.ftp.retrieve_symlinks = flag; },
    ["htmlify"] => |c, flag| { c.ftp.htmlify = flag; },
    ["use_proxy", "useproxy"] => |c, flag| { c.proxy.use_proxy = flag; },
    ["netrc"] => |c, flag| { c.use_netrc = flag; },
    ["mirror"] => |c, flag| {
        if flag {
            c.recursive.enabled = true;
            c.timestamping = true;
            c.recursive.max_level = None;
            c.ftp.remove_listing = false;
        }
    },
    ["unlink"] => |c, flag| { c.unlink = flag; },
    ["xattr"] => |c, flag| { c.xattr = flag; },
    ["metalink_over_http", "metalink-over-http"] => |c, flag| { c.metalink.over_http = flag; },
    ["show_progress", "show-progress"] => |c, flag| { c.progress.force_noscroll = !flag; },
    ["iri"] => |c, flag| { c.iri.enabled = flag; },
    ["cache"] => |c, flag| { c.http.no_cache = !flag; },
    ["dirstruct", "dir_struct"] => |c, flag| {
        if !flag {
            c.no_directories = true;
        }
    },
    ["inet4only", "inet4-only"] => |c, flag| {
        if flag {
            c.force_ipv4 = true;
        }
    },
    ["inet6only", "inet6-only"] => |c, flag| {
        if flag {
            c.force_ipv6 = true;
        }
    },
    ["hsts"] => |c, flag| {
        #[cfg(feature = "hsts")]
        {
            c.hsts.enabled = flag;
        }
        #[cfg(not(feature = "hsts"))]
        {
            let _ = (c, flag);
        }
    },
    ["dns_cache"] => |c, flag| { c.no_dns_cache = !flag; },
    ["no_hsts", "no-hsts"] => |c, flag| {
        #[cfg(feature = "hsts")]
        {
            c.hsts.enabled = !flag;
        }
        #[cfg(not(feature = "hsts"))]
        {
            let _ = (c, flag);
        }
    },
    ["robots"] => |c, flag| { c.recursive.use_robots = flag; },
    ["trust_server_names", "trust-server-names"] => |c, flag| { c.trust_server_names = flag; },
    ["always-rest"] => |c, flag| { c.continue_download = flag; },
    ["ftps-implicit"] => |c, flag| { c.ftp.ftps_implicit = flag; },
    ["ftps-resume-ssl"] => |c, flag| { c.ftp.ftps_resume_ssl = flag; },
    ["ftps-clear-data-connection"] => |c, flag| { c.ftp.ftps_clear_data = flag; },
    ["ftps-fallback-to-ftp"] => |c, flag| { c.ftp.ftps_fallback = flag; },
    ["keep-badhash"] => |c, flag| { c.metalink.keep_badhash = flag; },
};

/// Apply a wgetrc `key = on|off` boolean. Returns `false` when the key is not
/// a known boolean option.
pub fn apply_onoff(config: &mut Config, name: &str, flag: bool) -> bool {
    match ONOFF.iter().find(|spec| spec.names.contains(&name)) {
        Some(spec) => {
            (spec.apply)(config, flag);
            true
        }
        None => false,
    }
}

/// A default-on option's positive/negative mapping: reads the parsed [`Args`]
/// and applies the corresponding configuration change when the flag is set.
pub struct DefaultOnSpec {
    /// Apply one option's positive/default-on intent to the configuration.
    pub apply: fn(&Args, &mut Config),
}

/// Declarative default-on mappings.
///
/// Several boolean options exist in both a positive and a `--no-FOO` form
/// while the underlying configuration field is expressed in the *negative*
/// (e.g. `--clobber`/`--no-clobber` ↔ `config.noclobber`). Their positive
/// forms previously lived as loose `if args.x { .. }` statements in
/// `config_mapping::apply_no_foo_negations`; they live here so the option's
/// positive and negative semantics are declared together with the rest of the
/// option metadata.
pub const DEFAULT_ON: &[DefaultOnSpec] = &[
    DefaultOnSpec {
        apply: |args, c| {
            if args.strict_comments {
                eprintln!("utwget: WARNING: --strict-comments is not effective: the HTML rewriter (lol_html) only implements browser-lenient comment rules.");
                c.recursive.strict_comments = true;
            }
        },
    },
    DefaultOnSpec {
        apply: |args, c| {
            if args.netrc {
                c.use_netrc = true;
            }
        },
    },
    DefaultOnSpec {
        apply: |args, c| {
            if args.hsts {
                c.hsts.enabled = true;
            }
        },
    },
    DefaultOnSpec {
        apply: |args, c| {
            if args.clobber == Some(true) {
                c.noclobber = false;
            }
            if args.clobber == Some(false) {
                c.noclobber = true;
            }
        },
    },
    DefaultOnSpec {
        apply: |args, c| {
            if args.parent == Some(true) {
                c.recursive.no_parent = false;
            }
            if args.parent == Some(false) {
                c.recursive.no_parent = true;
            }
        },
    },
    DefaultOnSpec {
        apply: |args, c| {
            if args.host_directories {
                c.no_host_directories = false;
            }
        },
    },
    DefaultOnSpec {
        apply: |args, c| {
            if args.directories {
                c.no_directories = false;
            }
        },
    },
    DefaultOnSpec {
        apply: |args, c| {
            if args.passive_ftp {
                c.ftp.passive = true;
            }
        },
    },
    DefaultOnSpec {
        apply: |args, c| {
            if args.cookies {
                c.cookie.enabled = true;
            }
        },
    },
    DefaultOnSpec {
        apply: |args, c| {
            if args.dns_cache {
                c.no_dns_cache = false;
            }
        },
    },
    DefaultOnSpec {
        apply: |args, c| {
            if args.if_modified_since {
                c.if_modified_since = true;
            }
        },
    },
    DefaultOnSpec {
        apply: |args, c| {
            if args.use_server_timestamps {
                c.use_server_timestamps = true;
            }
        },
    },
    DefaultOnSpec {
        apply: |args, c| {
            if args.iri {
                c.iri.enabled = true;
            }
        },
    },
    DefaultOnSpec {
        apply: |args, c| {
            if args.check_certificate {
                c.tls.check_certificate = ut_core::CheckCertMode::On;
            }
        },
    },
    DefaultOnSpec {
        apply: |args, c| {
            if args.remove_listing {
                c.ftp.remove_listing = true;
            }
        },
    },
    DefaultOnSpec {
        apply: |args, c| {
            if args.proxy {
                c.proxy.use_proxy = true;
            }
        },
    },
];

/// Apply every default-on positive mapping in declaration order.
pub fn apply_default_on(args: &Args, config: &mut Config) {
    for spec in DEFAULT_ON {
        (spec.apply)(args, config);
    }
}
