//! utwget CLI library.
//!
//! This crate provides the command-line interface for utwget,
//! including argument parsing, application logic, and internationalization.

pub mod app;
pub mod args;
pub mod askpass;
pub mod config_mapping;
pub mod entry;
pub mod exit_status;
pub mod i18n;
pub mod opt_spec;
pub mod signal;
pub mod value_parsers;
pub mod wgetrc;

// Re-export commonly used items
pub use i18n::{
    current_locale, get_supported_locales, is_locale_supported, set_locale, translate,
    translate_with_args,
};
