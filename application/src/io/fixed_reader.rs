use crate::io::SafeSliceMutExt;
use std::{
    io::Read,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, Chain, ReadBuf, Repeat, Take};

pub struct FixedReader<R: Read> {
    inner: R,
    size: usize,
    bytes_read: usize,
}

impl<R: Read> FixedReader<R> {
    pub fn new_with_fixed_bytes(inner: R, size: usize) -> Self {
        Self {
            inner,
            size,
            bytes_read: 0,
        }
    }
}

impl<R: Read> Read for FixedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.bytes_read >= self.size {
            return Ok(0);
        }

        let remaining = self.size - self.bytes_read;
        let to_read = std::cmp::min(buf.len(), remaining);

        let n = self.inner.read(buf.get_slice_mut(..to_read)?)?;

        if crate::unlikely(n == 0) {
            buf.get_slice_mut(..to_read)?.fill(0);

            self.bytes_read += to_read;
            return Ok(to_read);
        }

        self.bytes_read += n;
        Ok(n)
    }
}

pub struct AsyncFixedReader<R: AsyncRead + Unpin> {
    inner: Take<Chain<R, Repeat>>,
}

impl<R: AsyncRead + Unpin> AsyncFixedReader<R> {
    pub fn new_with_fixed_bytes(inner: R, size: usize) -> Self {
        Self {
            inner: inner.chain(tokio::io::repeat(0)).take(size as u64),
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for AsyncFixedReader<R> {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
