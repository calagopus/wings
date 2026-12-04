use crate::io::SafeDigestExt;
use sha1::{Digest, digest::Output};
use std::io::{Seek, SeekFrom, Write};

pub struct HashWriter<H: Digest, W: Write> {
    inner: W,
    hasher: Option<H>,
    hashed: u64,
}

impl<H: Digest, W: Write> HashWriter<H, W> {
    pub fn new_with_hasher(inner: W, hasher: H) -> Self {
        Self {
            inner,
            hasher: Some(hasher),
            hashed: 0,
        }
    }

    pub fn finish(self) -> (W, Option<Output<H>>) {
        (self.inner, self.hasher.map(Digest::finalize))
    }
}

impl<H: Digest, W: Write> Write for HashWriter<H, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let bytes_written = self.inner.write(buf)?;

        if let Some(hasher) = &mut self.hasher {
            hasher.safe_update(buf, bytes_written)?;
        }
        self.hashed += bytes_written as u64;

        Ok(bytes_written)
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl<H: Digest, W: Write + Seek> Seek for HashWriter<H, W> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let position = self.inner.seek(pos)?;
        if position != self.hashed {
            self.hasher = None;
        }

        Ok(position)
    }
}
