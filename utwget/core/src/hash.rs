//! Cryptographic hash functions for file integrity verification.
//!
//! This module provides SHA-1, SHA-256, and MD5 hash computation
//! for verifying downloaded file integrity.

use md5::Md5;
use sha2::Sha256;
use std::fs::File;
use std::io::{BufReader, Read};

/// Computes SHA-1 hash of a file.
///
/// # Arguments
///
/// * `path` - Path to the file to hash.
///
/// # Returns
///
/// The SHA-1 hash as a lowercase hexadecimal string.
///
/// # Errors
///
/// Returns an IO error if the file cannot be opened or read.
///
/// # Example
///
/// ```no_run
/// use ut_core::hash::sha1_file;
/// use std::path::Path;
///
/// let hash = sha1_file(Path::new("file.txt"))?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn sha1_file(path: &std::path::Path) -> std::io::Result<String> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    sha1_reader(&mut reader)
}

/// Computes SHA-1 hash from a reader.
///
/// # Arguments
///
/// * `reader` - A reader providing the data to hash.
///
/// # Returns
///
/// The SHA-1 hash as a lowercase hexadecimal string.
///
/// # Errors
///
/// Returns an IO error if the reader fails.
pub fn sha1_reader<R: Read>(reader: &mut R) -> std::io::Result<String> {
    hash_reader::<sha1::Sha1>(reader)
}

/// Computes SHA-256 hash of a file.
///
/// # Arguments
///
/// * `path` - Path to the file to hash.
///
/// # Returns
///
/// The SHA-256 hash as a lowercase hexadecimal string.
///
/// # Errors
///
/// Returns an IO error if the file cannot be opened or read.
///
/// # Example
///
/// ```no_run
/// use ut_core::hash::sha256_file;
/// use std::path::Path;
///
/// let hash = sha256_file(Path::new("file.txt"))?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn sha256_file(path: &std::path::Path) -> std::io::Result<String> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    sha256_reader(&mut reader)
}

/// Computes SHA-256 hash from a reader.
///
/// # Arguments
///
/// * `reader` - A reader providing the data to hash.
///
/// # Returns
///
/// The SHA-256 hash as a lowercase hexadecimal string.
///
/// # Errors
///
/// Returns an IO error if the reader fails.
pub fn sha256_reader<R: Read>(reader: &mut R) -> std::io::Result<String> {
    hash_reader::<Sha256>(reader)
}

/// Computes MD5 hash of a file.
///
/// # Arguments
///
/// * `path` - Path to the file to hash.
///
/// # Returns
///
/// The MD5 hash as a lowercase hexadecimal string.
///
/// # Errors
///
/// Returns an IO error if the file cannot be opened or read.
///
/// # Example
///
/// ```no_run
/// use ut_core::hash::md5_file;
/// use std::path::Path;
///
/// let hash = md5_file(Path::new("file.txt"))?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn md5_file(path: &std::path::Path) -> std::io::Result<String> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    md5_reader(&mut reader)
}

/// Computes MD5 hash from a reader.
///
/// # Arguments
///
/// * `reader` - A reader providing the data to hash.
///
/// # Returns
///
/// The MD5 hash as a lowercase hexadecimal string.
///
/// # Errors
///
/// Returns an IO error if the reader fails.
pub fn md5_reader<R: Read>(reader: &mut R) -> std::io::Result<String> {
    hash_reader::<Md5>(reader)
}

/// Generic streaming hash-to-hex (审查 §3.5 单源化)：8192 缓冲逐块
/// 喂入任意 `Digest` 并输出小写十六进制——此前 core 内 sha1/sha256/md5
/// 三份相同循环、metalink 又一份，现统一收敛于此（metalink 的
/// compute_with 亦委托本函数）。
///
/// # Errors
///
/// Returns an IO error if the reader fails.
pub fn hash_reader<D: md5::Digest>(mut reader: impl Read) -> std::io::Result<String> {
    let mut hasher = D::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode(&hasher.finalize()))
}

/// Converts bytes to lowercase hexadecimal string.
///
/// # Arguments
///
/// * `bytes` - The bytes to encode.
///
/// # Returns
///
/// A string of two hex digits per byte.
pub fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _ = write!(out, "{:02x}", b);
            out
        })
}
