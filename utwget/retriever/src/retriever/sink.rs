//! The byte destination of a transfer.
//!
//! [`TransferSink`] is the single "where downloaded bytes go" type shared by
//! the HTTP and FTP single-file paths: a plain writer, or a writer that
//! transparently decompresses a `Content-Encoding: gzip` body. It also owns
//! the transfer-end flush / gzip-trailer validation, so callers no longer
//! each re-implement the `enum { Plain, Gzip }` + finish dance.

use std::io::{self, Write};

/// A transfer's byte destination.
pub(crate) enum TransferSink {
    /// Bytes written verbatim.
    Plain(Box<dyn Write>),
    /// Bytes decompressed from gzip before reaching the underlying writer.
    #[cfg(feature = "compression")]
    Gzip(flate2::write::GzDecoder<Box<dyn Write>>),
}

impl TransferSink {
    /// Wrap `writer` as a plain sink.
    pub(crate) fn plain(writer: Box<dyn Write>) -> Self {
        TransferSink::Plain(writer)
    }

    /// Wrap `writer` in a gzip decompressor (`Content-Encoding: gzip`).
    #[cfg(feature = "compression")]
    pub(crate) fn gzip(writer: Box<dyn Write>) -> Self {
        TransferSink::Gzip(flate2::write::GzDecoder::new(writer))
    }

    /// Flush the destination and, for a gzip sink, validate the trailer.
    ///
    /// A trailing-garbage / truncated-gzip error is surfaced here (the
    /// underlying file may otherwise be silently truncated).
    pub(crate) fn finish(self) -> io::Result<()> {
        match self {
            TransferSink::Plain(mut w) => w.flush(),
            #[cfg(feature = "compression")]
            TransferSink::Gzip(d) => d.finish().map(|_| ()),
        }
    }
}

impl Write for TransferSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            TransferSink::Plain(w) => w.write(buf),
            #[cfg(feature = "compression")]
            TransferSink::Gzip(d) => d.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            TransferSink::Plain(w) => w.flush(),
            #[cfg(feature = "compression")]
            TransferSink::Gzip(d) => d.flush(),
        }
    }
}
